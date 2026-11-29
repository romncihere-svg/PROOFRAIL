"""Migration 0019: Explicit fingerprint versioning for legacy record compatibility.

Revision ID: 0019_p1_fingerprint_version
Revises: 0018_p1_missing_expiry_recovery
Create Date: 2026-11-25

Security & Architecture:
1. Adds fingerprint_version INTEGER NOT NULL DEFAULT 1 to execution.actions.
2. Identifies all existing stored records as legacy (version 1) fingerprint records.
3. New action submissions use version 2 (full 10-field semantic canonical fingerprint).
4. Fail-closed downgrade cleanly drops the fingerprint_version column.
"""

from alembic import op

# revision identifiers, used by Alembic. Length must be <= 32 chars.
revision = "0019_p1_fingerprint_version"
down_revision = "0018_p1_missing_expiry_recovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE execution.actions
            ADD COLUMN IF NOT EXISTS fingerprint_version INTEGER NOT NULL DEFAULT 1;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE execution.actions
            DROP COLUMN IF EXISTS fingerprint_version;
        """
    )
