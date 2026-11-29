"""M2: Transactional Execution Control, Durable Idempotency, Fencing, and Outbox.

Establishes core M2 transaction control capabilities:
1. Enhances execution.actions:
   - Adds concurrency version counter (version INT NOT NULL DEFAULT 1).
   - Adds worker lease management (worker_id VARCHAR(128), lease_expires_at TIMESTAMPTZ).
   - Adds canonical request fingerprint (request_fingerprint VARCHAR(64) NOT NULL DEFAULT '').
   - Adds authorization assertion reference (authorization_ref VARCHAR(256) NULL).
   - Adds dispatch timestamp and action expiration (dispatched_at TIMESTAMPTZ, expires_at TIMESTAMPTZ).
   - Adds failure metadata (failure_metadata JSONB NULL).
   - Normalizes legacy M0 status values and adds check constraint on status enforcing valid execution lifecycle states.
2. Implements database-level state transition enforcement:
   - Function execution.enforce_action_state_transition() enforcing permitted lifecycle transitions
     and forbidding transitions out of terminal states (SUCCEEDED, FAILED, CANCELLED, EXPIRED).
   - Trigger trg_enforce_action_state_transitions on execution.actions.
3. Implements atomic monotonic fencing coordination:
   - Function execution.next_fencing_token(counter_name text) returning atomic monotonically
     incremented tokens from execution.fencing_coordination.
4. Implements transactional dispatch outbox:
   - Creates execution.dispatch_outbox table transactionally coupled to execution records.
   - Enforces PostgreSQL Row-Level Security (RLS) with ENABLE and FORCE ROW LEVEL SECURITY.
   - Creates tenant isolation policy for execution.dispatch_outbox.
   - Configures least-privilege runtime grants to proofrail_app.

Revision ID: 0009_m2_execution_control
Revises: 0008_m1_admin_auth_hardening
Create Date: 2026-11-22 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_m2_execution_control"
down_revision: str | None = "0008_m1_admin_auth_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 0. Normalize any existing legacy action status values before applying check constraint
    op.execute("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;")
    op.execute(
        "UPDATE execution.actions SET status = 'PROPOSED' WHERE status = 'PENDING_APPROVAL';"
    )
    op.execute("UPDATE execution.actions SET status = 'SUCCEEDED' WHERE status = 'COMPLETED';")
    op.execute("ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;")

    # 1. Add M2 columns to execution.actions
    op.add_column(
        "actions",
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        schema="execution",
    )
    op.add_column(
        "actions",
        sa.Column("worker_id", sa.String(length=128), nullable=True),
        schema="execution",
    )
    op.add_column(
        "actions",
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        schema="execution",
    )
    op.add_column(
        "actions",
        sa.Column(
            "request_fingerprint",
            sa.String(length=64),
            server_default=sa.text("''"),
            nullable=False,
        ),
        schema="execution",
    )
    op.add_column(
        "actions",
        sa.Column("authorization_ref", sa.String(length=256), nullable=True),
        schema="execution",
    )
    op.add_column(
        "actions",
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        schema="execution",
    )
    op.add_column(
        "actions",
        sa.Column("dispatched_at", sa.DateTime(timezone=True), nullable=True),
        schema="execution",
    )
    op.add_column(
        "actions",
        sa.Column(
            "failure_metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
        schema="execution",
    )

    # 2. Add lifecycle status constraint and indexes on execution.actions
    op.create_check_constraint(
        "ck_actions_status",
        "actions",
        "status IN ('PROPOSED', 'AUTHORIZED', 'QUEUED', 'DISPATCHING', 'DISPATCHED', "
        "'AWAITING_VERIFICATION', 'SUCCEEDED', 'FAILED', 'UNKNOWN', 'CANCELLED', 'EXPIRED')",
        schema="execution",
    )
    op.create_index(
        "ix_actions_tenant_status",
        "actions",
        ["tenant_id", "status"],
        unique=False,
        schema="execution",
    )
    op.create_index(
        "ix_actions_worker_lease",
        "actions",
        ["worker_id", "lease_expires_at"],
        unique=False,
        schema="execution",
    )
    op.create_index(
        "ix_actions_fingerprint",
        "actions",
        ["tenant_id", "request_fingerprint"],
        unique=False,
        schema="execution",
    )

    # 3. Create execution.dispatch_outbox table
    op.create_table(
        "dispatch_outbox",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "fencing_token",
            sa.BigInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default="PENDING",
            nullable=False,
        ),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "retry_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "max_retries",
            sa.Integer(),
            server_default=sa.text("3"),
            nullable=False,
        ),
        sa.Column(
            "next_attempt_after",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_dispatch_outbox_action_id_actions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_dispatch_outbox_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_dispatch_outbox")),
        sa.UniqueConstraint("tenant_id", "action_id", name="uq_dispatch_outbox_tenant_action"),
        sa.CheckConstraint(
            "status IN ('PENDING', 'DISPATCHING', 'PROCESSED', 'FAILED', 'AMBIGUOUS')",
            name="ck_dispatch_outbox_status",
        ),
        schema="execution",
    )
    op.create_index(
        "ix_dispatch_outbox_pending",
        "dispatch_outbox",
        ["tenant_id", "status", "next_attempt_after"],
        unique=False,
        schema="execution",
    )

    # 4. Enforce RLS on execution.dispatch_outbox
    op.execute("ALTER TABLE execution.dispatch_outbox ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.dispatch_outbox FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation_dispatch_outbox ON execution.dispatch_outbox FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
        """
    )

    # 5. Create atomic monotonic fencing token generator function
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.next_fencing_token(p_counter_name text DEFAULT 'global_action_fencing')
        RETURNS bigint
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, public, pg_temp
        AS $$
        DECLARE
            v_token bigint;
        BEGIN
            INSERT INTO execution.fencing_coordination (counter_name, current_token, last_reseeded_at, updated_at)
            VALUES (p_counter_name, 1, clock_timestamp(), clock_timestamp())
            ON CONFLICT (counter_name)
            DO UPDATE SET
                current_token = execution.fencing_coordination.current_token + 1,
                updated_at = clock_timestamp()
            RETURNING current_token INTO v_token;
            RETURN v_token;
        END;
        $$;
        """
    )

    # 6. Create database-level action state transition enforcement function and trigger
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.enforce_action_state_transition()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, public, pg_temp
        AS $$
        DECLARE
            v_valid boolean := false;
        BEGIN
            -- Legacy compatibility normalization
            IF NEW.status = 'PENDING_APPROVAL' THEN
                NEW.status := 'PROPOSED';
            ELSIF NEW.status = 'COMPLETED' THEN
                NEW.status := 'SUCCEEDED';
            END IF;

            IF TG_OP = 'INSERT' THEN
                RETURN NEW;
            END IF;

            IF OLD.status = NEW.status THEN
                NEW.updated_at := clock_timestamp();
                RETURN NEW;
            END IF;

            -- Terminal states cannot transition to any new state
            IF OLD.status IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'EXPIRED') THEN
                RAISE EXCEPTION 'Cannot transition action % from terminal state % to %',
                    OLD.id, OLD.status, NEW.status
                    USING ERRCODE = 'check_violation';
            END IF;

            -- Evaluate permitted state transitions
            IF OLD.status = 'PROPOSED' AND NEW.status IN ('AUTHORIZED', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'AUTHORIZED' AND NEW.status IN ('QUEUED', 'DISPATCHING', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'QUEUED' AND NEW.status IN ('DISPATCHING', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'DISPATCHING' AND NEW.status IN ('DISPATCHED', 'SUCCEEDED', 'QUEUED', 'FAILED', 'UNKNOWN', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'DISPATCHED' AND NEW.status IN ('AWAITING_VERIFICATION', 'SUCCEEDED', 'FAILED', 'UNKNOWN') THEN
                v_valid := true;
            ELSIF OLD.status = 'AWAITING_VERIFICATION' AND NEW.status IN ('SUCCEEDED', 'FAILED', 'UNKNOWN') THEN
                v_valid := true;
            ELSIF OLD.status = 'UNKNOWN' AND NEW.status IN ('SUCCEEDED', 'FAILED') THEN
                v_valid := true;
            END IF;

            IF NOT v_valid THEN
                RAISE EXCEPTION 'Illegal state transition from % to % for action %',
                    OLD.status, NEW.status, OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;

            -- Automatic timestamp maintenance
            NEW.updated_at := clock_timestamp();
            IF NEW.status IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'EXPIRED') AND NEW.completed_at IS NULL THEN
                NEW.completed_at := clock_timestamp();
            END IF;
            IF NEW.status = 'DISPATCHED' AND NEW.dispatched_at IS NULL THEN
                NEW.dispatched_at := clock_timestamp();
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_enforce_action_state_transitions
        BEFORE INSERT OR UPDATE OF status ON execution.actions
        FOR EACH ROW
        EXECUTE FUNCTION execution.enforce_action_state_transition();
        """
    )

    # 7. Grant permissions to proofrail_app
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON execution.dispatch_outbox TO proofrail_app;
                GRANT EXECUTE ON FUNCTION execution.next_fencing_token(text) TO proofrail_app;
                GRANT EXECUTE ON FUNCTION execution.enforce_action_state_transition() TO proofrail_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    # 1. Drop trigger and functions
    op.execute("DROP TRIGGER IF EXISTS trg_enforce_action_state_transitions ON execution.actions;")
    op.execute("DROP FUNCTION IF EXISTS execution.enforce_action_state_transition();")
    op.execute("DROP FUNCTION IF EXISTS execution.next_fencing_token(text);")

    # 2. Drop execution.dispatch_outbox table
    op.drop_table("dispatch_outbox", schema="execution")

    # 3. Drop indexes, constraints, and columns from execution.actions
    op.drop_index("ix_actions_fingerprint", table_name="actions", schema="execution")
    op.drop_index("ix_actions_worker_lease", table_name="actions", schema="execution")
    op.drop_index("ix_actions_tenant_status", table_name="actions", schema="execution")
    op.drop_constraint("ck_actions_status", "actions", schema="execution", type_="check")

    op.drop_column("actions", "failure_metadata", schema="execution")
    op.drop_column("actions", "dispatched_at", schema="execution")
    op.drop_column("actions", "expires_at", schema="execution")
    op.drop_column("actions", "authorization_ref", schema="execution")
    op.drop_column("actions", "request_fingerprint", schema="execution")
    op.drop_column("actions", "lease_expires_at", schema="execution")
    op.drop_column("actions", "worker_id", schema="execution")
    op.drop_column("actions", "version", schema="execution")
