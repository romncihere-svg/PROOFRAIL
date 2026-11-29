"""M2 Security Remediation: Multi-Tenant Foreign Keys, Outbox Integrity, and Authoritative Execution Control.

Remediates M2 source review security findings:
1. Adds composite unique constraint on execution.actions (tenant_id, id).
2. Updates execution.dispatch_outbox:
   - Replaces single-column action_id foreign key with composite (tenant_id, action_id)
     referencing execution.actions (tenant_id, id) ON DELETE CASCADE.
   - Updates status check constraint to include 'UNAUTHORIZED' status.
3. Updates execution.action_dispatch_gates:
   - Replaces single-column action_id foreign key with composite (tenant_id, action_id)
     referencing execution.actions (tenant_id, id) ON DELETE CASCADE.
4. Updates execution.egress_journal:
   - Replaces single-column action_id foreign key with composite (tenant_id, action_id)
     referencing execution.actions (tenant_id, id) ON DELETE CASCADE.

Revision ID: 0010_m2_security_remediation
Revises: 0009_m2_execution_control
Create Date: 2026-11-22 14:30:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0010_m2_security_remediation"
down_revision: str | None = "0009_m2_execution_control"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Add composite unique constraint on execution.actions (tenant_id, id)
    op.create_unique_constraint(
        "uq_actions_tenant_id",
        "actions",
        ["tenant_id", "id"],
        schema="execution",
    )

    # 2. Update execution.dispatch_outbox check constraint and foreign key
    op.drop_constraint(
        "ck_dispatch_outbox_status",
        "dispatch_outbox",
        schema="execution",
        type_="check",
    )
    op.create_check_constraint(
        "ck_dispatch_outbox_status",
        "dispatch_outbox",
        "status IN ('UNAUTHORIZED', 'PENDING', 'DISPATCHING', 'PROCESSED', 'FAILED', 'AMBIGUOUS')",
        schema="execution",
    )

    op.drop_constraint(
        "fk_dispatch_outbox_action_id_actions",
        "dispatch_outbox",
        schema="execution",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_dispatch_outbox_tenant_action",
        "dispatch_outbox",
        "actions",
        ["tenant_id", "action_id"],
        ["tenant_id", "id"],
        source_schema="execution",
        referent_schema="execution",
        ondelete="CASCADE",
    )

    # 3. Update execution.action_dispatch_gates foreign key
    op.drop_constraint(
        "fk_action_dispatch_gates_action_id_actions",
        "action_dispatch_gates",
        schema="execution",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_action_dispatch_gates_tenant_action",
        "action_dispatch_gates",
        "actions",
        ["tenant_id", "action_id"],
        ["tenant_id", "id"],
        source_schema="execution",
        referent_schema="execution",
        ondelete="CASCADE",
    )

    # 4. Update execution.egress_journal foreign key
    op.drop_constraint(
        "fk_egress_journal_action_id_actions",
        "egress_journal",
        schema="execution",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_egress_journal_tenant_action",
        "egress_journal",
        "actions",
        ["tenant_id", "action_id"],
        ["tenant_id", "id"],
        source_schema="execution",
        referent_schema="execution",
        ondelete="CASCADE",
    )


def downgrade() -> None:
    # 1. Revert execution.egress_journal foreign key
    op.drop_constraint(
        "fk_egress_journal_tenant_action",
        "egress_journal",
        schema="execution",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_egress_journal_action_id_actions",
        "egress_journal",
        "actions",
        ["action_id"],
        ["id"],
        source_schema="execution",
        referent_schema="execution",
        ondelete="CASCADE",
    )

    # 2. Revert execution.action_dispatch_gates foreign key
    op.drop_constraint(
        "fk_action_dispatch_gates_tenant_action",
        "action_dispatch_gates",
        schema="execution",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_action_dispatch_gates_action_id_actions",
        "action_dispatch_gates",
        "actions",
        ["action_id"],
        ["id"],
        source_schema="execution",
        referent_schema="execution",
        ondelete="CASCADE",
    )

    # 3. Revert execution.dispatch_outbox foreign key and check constraint
    op.drop_constraint(
        "fk_dispatch_outbox_tenant_action",
        "dispatch_outbox",
        schema="execution",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_dispatch_outbox_action_id_actions",
        "dispatch_outbox",
        "actions",
        ["action_id"],
        ["id"],
        source_schema="execution",
        referent_schema="execution",
        ondelete="CASCADE",
    )
    op.drop_constraint(
        "ck_dispatch_outbox_status",
        "dispatch_outbox",
        schema="execution",
        type_="check",
    )
    op.create_check_constraint(
        "ck_dispatch_outbox_status",
        "dispatch_outbox",
        "status IN ('PENDING', 'DISPATCHING', 'PROCESSED', 'FAILED', 'AMBIGUOUS')",
        schema="execution",
    )

    # 4. Drop composite unique constraint on execution.actions
    op.drop_constraint(
        "uq_actions_tenant_id",
        "actions",
        schema="execution",
        type_="unique",
    )
