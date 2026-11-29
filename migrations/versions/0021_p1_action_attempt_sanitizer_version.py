"""Migration 0021: ActionAttempt Explicit Sanitizer Versioning (P1-03).

Revision ID: 0021_p1_attempt_sanitizer_ver
Revises: 0020_p1_protected_payload
Create Date: 2026-11-26

Explicit sanitizer-version tracking for ActionAttempt sanitized representations.
Backfills historical records with sanitizer_version = 1.
"""

from alembic import op

# revision identifiers, used by Alembic. Length must be <= 32 chars.
revision = "0021_p1_attempt_sanitizer_ver"
down_revision = "0020_p1_protected_payload"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Add sanitizer_version column to execution.action_attempts
    op.execute(
        """
        ALTER TABLE execution.action_attempts
            ADD COLUMN IF NOT EXISTS sanitizer_version INTEGER NOT NULL DEFAULT 1;
        """
    )

    # 2. Backfill historical records with version 1
    op.execute(
        """
        UPDATE execution.action_attempts
        SET sanitizer_version = 1
        WHERE sanitizer_version IS NULL OR sanitizer_version != 1;
        """
    )


def downgrade() -> None:
    # Remove sanitizer_version column from execution.action_attempts
    op.execute(
        """
        ALTER TABLE execution.action_attempts
            DROP COLUMN IF EXISTS sanitizer_version;
        """
    )
