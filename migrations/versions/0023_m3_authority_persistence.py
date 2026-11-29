"""Migration 0023: Independent Evidence Authority & Durable Credential Authority Persistence (M3-01 P0-07 / P0-08).

Revision ID: 0023_m3_authority_persistence
Revises: 0022_m3_egress_proxy_role
Create Date: 2026-11-26

Security & Architecture:
1. Creates `evidence.adapter_identities` storing independently provisioned Ed25519
   public-key signing identities for external adapters and human operators.
   `proofrail_proxy` receives read-only SELECT access (cannot forge or register keys).
2. Creates `evidence.consumed_receipts` enforcing single-use anti-replay on external
   evidence receipts under forced tenant RLS (`proofrail_proxy` INSERT/SELECT only).
3. Creates `execution.egress_credentials` persisting dynamic credential leases and
   authoritative revocations across process restarts under forced tenant RLS
   (`proofrail_proxy` SELECT/INSERT/UPDATE only; zero `DELETE`, zero `proofrail_app` access).
4. Fails closed cleanly on downgrade by dropping the new M3 authority persistence objects
   and revoking grants.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic. Length must be <= 32 chars.
revision = "0023_m3_authority_persistence"
down_revision = "0022_m3_egress_proxy_role"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Independently provisioned public-key identities for adapters and operators
    op.create_table(
        "adapter_identities",
        sa.Column("identity_id", sa.String(length=128), primary_key=True, nullable=False),
        sa.Column("adapter_kind", sa.String(length=64), nullable=False),
        sa.Column(
            "allowed_event_types",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="[]",
        ),
        sa.Column("algorithm", sa.String(length=32), nullable=False, server_default="Ed25519"),
        sa.Column("public_key_pem", sa.Text(), nullable=False),
        sa.Column("bound_operator_id", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="ACTIVE"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        schema="evidence",
    )

    # 2. Tenant-scoped anti-replay consumed receipt ledger
    op.create_table(
        "consumed_receipts",
        sa.Column("receipt_digest", sa.String(length=64), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("journal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "identity_id",
            sa.String(length=128),
            sa.ForeignKey("evidence.adapter_identities.identity_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("receipt_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "consumed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        schema="evidence",
    )
    op.create_index(
        "ix_consumed_receipts_tenant_action",
        "consumed_receipts",
        ["tenant_id", "action_id"],
        schema="evidence",
    )

    op.execute(
        """
        ALTER TABLE evidence.consumed_receipts ENABLE ROW LEVEL SECURITY;
        ALTER TABLE evidence.consumed_receipts FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_consumed_receipts ON evidence.consumed_receipts
            FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )

    # 3. Persistent credential authority leases & revocations surviving proxy restarts
    op.create_table(
        "egress_credentials",
        sa.Column("journal_id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider_id", sa.String(length=128), nullable=False),
        sa.Column("credential_scope", sa.String(length=256), nullable=False),
        sa.Column("lease_id", sa.String(length=256), nullable=False),
        sa.Column("authority_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="ACTIVE"),
        sa.Column(
            "issued_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_receipt", sa.Text(), nullable=True),
        sa.Column("revocation_reason", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_egress_credentials_tenant_action",
            ondelete="CASCADE",
        ),
        schema="execution",
    )
    op.create_index(
        "ix_egress_credentials_tenant_action",
        "egress_credentials",
        ["tenant_id", "action_id"],
        schema="execution",
    )

    op.execute(
        """
        ALTER TABLE execution.egress_credentials ENABLE ROW LEVEL SECURITY;
        ALTER TABLE execution.egress_credentials FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_egress_credentials ON execution.egress_credentials
            FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )

    # 4. Least-privilege role grants
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_proxy') THEN
                GRANT SELECT ON evidence.adapter_identities TO proofrail_proxy;
                GRANT SELECT, INSERT ON evidence.consumed_receipts TO proofrail_proxy;
                GRANT SELECT, INSERT, UPDATE ON execution.egress_credentials TO proofrail_proxy;
            END IF;

            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE ALL ON evidence.adapter_identities FROM proofrail_app;
                REVOKE ALL ON evidence.consumed_receipts FROM proofrail_app;
                REVOKE ALL ON execution.egress_credentials FROM proofrail_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_proxy') THEN
                REVOKE ALL ON execution.egress_credentials FROM proofrail_proxy;
                REVOKE ALL ON evidence.consumed_receipts FROM proofrail_proxy;
                REVOKE ALL ON evidence.adapter_identities FROM proofrail_proxy;
            END IF;
        END $$;
        """
    )

    op.execute(
        "DROP POLICY IF EXISTS tenant_isolation_egress_credentials ON execution.egress_credentials;"
    )
    op.drop_index("ix_egress_credentials_tenant_action", table_name="egress_credentials", schema="execution")
    op.drop_table("egress_credentials", schema="execution")

    op.execute(
        "DROP POLICY IF EXISTS tenant_isolation_consumed_receipts ON evidence.consumed_receipts;"
    )
    op.drop_index("ix_consumed_receipts_tenant_action", table_name="consumed_receipts", schema="evidence")
    op.drop_table("consumed_receipts", schema="evidence")

    op.drop_table("adapter_identities", schema="evidence")
