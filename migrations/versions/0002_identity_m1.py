"""Identity schema additions for Milestone 1.

Revision ID: 0002_identity_m1
Revises: 0001_initial_schema
Create Date: 2026-11-20 00:05:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0002_identity_m1"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Add columns to identity.users
    op.add_column(
        "users",
        sa.Column("failed_login_attempts", sa.Integer(), server_default="0", nullable=False),
        schema="identity",
    )
    op.add_column(
        "users",
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        schema="identity",
    )
    op.add_column(
        "users",
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        schema="identity",
    )
    op.add_column(
        "users",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        schema="identity",
    )

    # 2. Add columns to identity.agents
    op.add_column(
        "agents",
        sa.Column("environment_id", postgresql.UUID(as_uuid=True), nullable=True),
        schema="identity",
    )
    op.create_foreign_key(
        "fk_agents_environment_id_environments",
        "agents",
        "environments",
        ["environment_id"],
        ["id"],
        source_schema="identity",
        referent_schema="identity",
        ondelete="SET NULL",
    )

    # 3. Add columns to identity.api_keys
    op.add_column(
        "api_keys",
        sa.Column("environment_id", postgresql.UUID(as_uuid=True), nullable=True),
        schema="identity",
    )
    op.create_foreign_key(
        "fk_api_keys_environment_id_environments",
        "api_keys",
        "environments",
        ["environment_id"],
        ["id"],
        source_schema="identity",
        referent_schema="identity",
        ondelete="CASCADE",
    )
    op.add_column(
        "api_keys",
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        schema="identity",
    )
    op.add_column(
        "api_keys",
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        schema="identity",
    )
    op.add_column(
        "api_keys",
        sa.Column("superseded_by_id", postgresql.UUID(as_uuid=True), nullable=True),
        schema="identity",
    )
    op.create_foreign_key(
        "fk_api_keys_superseded_by_id_api_keys",
        "api_keys",
        "api_keys",
        ["superseded_by_id"],
        ["id"],
        source_schema="identity",
        referent_schema="identity",
        ondelete="SET NULL",
    )

    # 4. Update RLS policies on identity.api_keys and identity.users to permit pre-auth lookups
    op.execute(
        """
        DROP POLICY IF EXISTS tenant_isolation_api_keys ON identity.api_keys;
        CREATE POLICY tenant_isolation_api_keys ON identity.api_keys FOR ALL
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
                OR current_setting('app.is_authenticating', true) = 'true'
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            );

        DROP POLICY IF EXISTS tenant_isolation_users ON identity.users;
        CREATE POLICY tenant_isolation_users ON identity.users FOR ALL
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
                OR current_setting('app.is_authenticating', true) = 'true'
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            );
        """
    )


def downgrade() -> None:
    # Reverse identity.api_keys additions
    op.drop_constraint(
        "fk_api_keys_superseded_by_id_api_keys",
        "api_keys",
        schema="identity",
        type_="foreignkey",
    )
    op.drop_column("api_keys", "superseded_by_id", schema="identity")
    op.drop_column("api_keys", "revoked_at", schema="identity")
    op.drop_column("api_keys", "is_active", schema="identity")
    op.drop_constraint(
        "fk_api_keys_environment_id_environments",
        "api_keys",
        schema="identity",
        type_="foreignkey",
    )
    op.drop_column("api_keys", "environment_id", schema="identity")

    # Reverse identity.agents additions
    op.drop_constraint(
        "fk_agents_environment_id_environments",
        "agents",
        schema="identity",
        type_="foreignkey",
    )
    op.drop_column("agents", "environment_id", schema="identity")

    # Reverse identity.users additions
    op.drop_column("users", "updated_at", schema="identity")
    op.drop_column("users", "last_login_at", schema="identity")
    op.drop_column("users", "locked_until", schema="identity")
    op.drop_column("users", "failed_login_attempts", schema="identity")
