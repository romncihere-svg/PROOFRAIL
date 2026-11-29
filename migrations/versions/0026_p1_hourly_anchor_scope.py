"""Migration 0026: Durable Hourly Merkle Anchor Scope & Restart Schedule Index (P1-34).

Revision ID: 0026_p1_hourly_anchor_scope
Revises: 0025_m4_evidence_discovery
Create Date: 2026-11-27
"""

from alembic import op

revision = "0026_p1_hourly_anchor_scope"
down_revision = "0025_m4_evidence_discovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE evidence.merkle_anchors
            ADD COLUMN IF NOT EXISTS anchor_scope VARCHAR(16) NOT NULL DEFAULT 'MICRO_BATCH';

        CREATE INDEX IF NOT EXISTS ix_merkle_anchors_tenant_scope_anchored
            ON evidence.merkle_anchors (tenant_id, anchor_scope, anchored_at DESC);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP INDEX IF EXISTS evidence.ix_merkle_anchors_tenant_scope_anchored;
        ALTER TABLE evidence.merkle_anchors
            DROP COLUMN IF EXISTS anchor_scope;
        """
    )
