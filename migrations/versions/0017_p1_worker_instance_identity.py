"""Migration 0017: Unique worker instance identity and lease ownership.

Revision ID: 0017_p1_worker_instance_identity
Revises: 0016_m2_lease_recovery_discovery
Create Date: 2026-11-24

Security & Architecture:
1. Adds worker_instance_id VARCHAR(128) NULL to execution.actions to track individual worker process instance identity separately from authenticated agent identity.
2. Adds worker_instance_id VARCHAR(128) NULL to execution.action_attempts for auditability of specific worker instance dispatch executions.
3. Fail-closed downgrade cleanly drops the worker_instance_id columns.
"""

from alembic import op

# revision identifiers, used by Alembic.
revision = "0017_p1_worker_instance_identity"
down_revision = "0016_m2_lease_recovery_discovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE execution.actions
            ADD COLUMN IF NOT EXISTS worker_instance_id VARCHAR(128);

        ALTER TABLE execution.action_attempts
            ADD COLUMN IF NOT EXISTS worker_instance_id VARCHAR(128);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE execution.action_attempts
            DROP COLUMN IF EXISTS worker_instance_id;

        ALTER TABLE execution.actions
            DROP COLUMN IF EXISTS worker_instance_id;
        """
    )
