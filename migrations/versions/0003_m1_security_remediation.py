"""M1 Security Remediation: Strict RLS, Tenant Memberships, Invitations, and Security Definer Lookups.

Revision ID: 0003_m1_security_remediation
Revises: 0002_identity_m1
Create Date: 2026-11-20 01:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0003_m1_security_remediation"
down_revision: str | None = "0002_identity_m1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Eliminate caller-settable session variable RLS bypass from identity.api_keys and identity.users
    op.execute(
        """
        DROP POLICY IF EXISTS tenant_isolation_api_keys ON identity.api_keys;
        CREATE POLICY tenant_isolation_api_keys ON identity.api_keys FOR ALL
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            );

        DROP POLICY IF EXISTS tenant_isolation_users ON identity.users;
        CREATE POLICY tenant_isolation_users ON identity.users FOR ALL
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            );
        """
    )

    # 2. Create identity.tenant_memberships table
    op.create_table(
        "tenant_memberships",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role", sa.String(length=64), nullable=False, server_default="operator"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="active"),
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
            ["tenant_id"],
            ["identity.tenants.id"],
            name="fk_tenant_memberships_tenant_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["identity.users.id"],
            name="fk_tenant_memberships_user_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_tenant_memberships"),
        sa.UniqueConstraint("user_id", "tenant_id", name="uq_user_tenant_membership"),
        schema="identity",
    )
    op.create_index(
        "idx_tenant_memberships_tenant_user",
        "tenant_memberships",
        ["tenant_id", "user_id"],
        schema="identity",
    )
    op.create_index(
        "idx_tenant_memberships_user_status",
        "tenant_memberships",
        ["user_id", "status"],
        schema="identity",
    )

    # RLS for identity.tenant_memberships
    op.execute(
        """
        ALTER TABLE identity.tenant_memberships ENABLE ROW LEVEL SECURITY;
        ALTER TABLE identity.tenant_memberships FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_tenant_memberships ON identity.tenant_memberships FOR ALL
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            );
        """
    )

    # 3. Create identity.user_invitations table
    op.create_table(
        "user_invitations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=64), nullable=False, server_default="operator"),
        sa.Column("invitation_token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_claimed", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("claimed_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("is_revoked", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("invited_by_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["claimed_by_user_id"],
            ["identity.users.id"],
            name="fk_user_invitations_claimed_by",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["invited_by_user_id"],
            ["identity.users.id"],
            name="fk_user_invitations_invited_by",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_user_id"],
            ["identity.users.id"],
            name="fk_user_invitations_revoked_by",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name="fk_user_invitations_tenant_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_user_invitations"),
        sa.UniqueConstraint("invitation_token_hash", name="uq_user_invitations_token_hash"),
        schema="identity",
    )
    op.create_index(
        "idx_user_invitations_tenant",
        "user_invitations",
        ["tenant_id"],
        schema="identity",
    )

    # RLS for identity.user_invitations
    op.execute(
        """
        ALTER TABLE identity.user_invitations ENABLE ROW LEVEL SECURITY;
        ALTER TABLE identity.user_invitations FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_user_invitations ON identity.user_invitations FOR ALL
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
            );
        """
    )

    # 4. Backfill existing users into tenant_memberships
    op.execute(
        """
        INSERT INTO identity.tenant_memberships (user_id, tenant_id, role, status)
        SELECT id, tenant_id, role, 'active'
        FROM identity.users
        ON CONFLICT (user_id, tenant_id) DO NOTHING;
        """
    )

    # 5. Create or replace SECURITY DEFINER lookup functions in identity schema
    op.execute(
        """
        DROP FUNCTION IF EXISTS identity.lookup_api_key_by_prefix(VARCHAR);
        CREATE OR REPLACE FUNCTION identity.lookup_api_key_by_prefix(p_key_prefix VARCHAR)
        RETURNS TABLE (
            id UUID,
            tenant_id UUID,
            agent_id UUID,
            environment_id UUID,
            key_prefix VARCHAR,
            key_hash VARCHAR,
            scopes JSONB,
            is_active BOOLEAN,
            expires_at TIMESTAMPTZ,
            revoked_at TIMESTAMPTZ,
            agent_is_active BOOLEAN,
            tenant_status VARCHAR
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
            SELECT
                k.id,
                k.tenant_id,
                k.agent_id,
                k.environment_id,
                k.key_prefix,
                k.key_hash,
                k.scopes,
                k.is_active,
                k.expires_at,
                k.revoked_at,
                COALESCE(a.is_active, true) AS agent_is_active,
                t.status AS tenant_status
            FROM identity.api_keys k
            LEFT JOIN identity.agents a ON a.id = k.agent_id
            JOIN identity.tenants t ON t.id = k.tenant_id
            WHERE k.key_prefix = p_key_prefix
            LIMIT 1;
        $$;

        DROP FUNCTION IF EXISTS identity.record_api_key_last_used(UUID);
        CREATE OR REPLACE FUNCTION identity.record_api_key_last_used(p_key_id UUID)
        RETURNS VOID
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
            UPDATE identity.api_keys
            SET last_used_at = clock_timestamp()
            WHERE id = p_key_id;
        $$;

        DROP FUNCTION IF EXISTS identity.lookup_user_for_auth(VARCHAR, UUID);
        DROP FUNCTION IF EXISTS identity.lookup_user_for_auth(VARCHAR);
        CREATE OR REPLACE FUNCTION identity.lookup_user_for_auth(p_email VARCHAR, p_tenant_id UUID DEFAULT NULL)
        RETURNS TABLE (
            id UUID,
            tenant_id UUID,
            email VARCHAR,
            full_name VARCHAR,
            role VARCHAR,
            password_hash VARCHAR,
            failed_login_attempts INT,
            locked_until TIMESTAMPTZ,
            is_active BOOLEAN,
            tenant_status VARCHAR
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
            SELECT
                u.id,
                u.tenant_id,
                u.email,
                u.full_name,
                u.role,
                u.password_hash,
                u.failed_login_attempts,
                u.locked_until,
                u.is_active,
                t.status AS tenant_status
            FROM identity.users u
            JOIN identity.tenants t ON t.id = u.tenant_id
            WHERE u.email = p_email
              AND (p_tenant_id IS NULL OR u.tenant_id = p_tenant_id)
            ORDER BY u.created_at ASC
            LIMIT 1;
        $$;

        DROP FUNCTION IF EXISTS identity.record_user_login_attempt(UUID, INT, TIMESTAMPTZ, BOOLEAN);
        CREATE OR REPLACE FUNCTION identity.record_user_login_attempt(
            p_user_id UUID,
            p_failed_attempts INT,
            p_locked_until TIMESTAMPTZ,
            p_success BOOLEAN
        )
        RETURNS VOID
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
            UPDATE identity.users
            SET
                failed_login_attempts = CASE WHEN p_success THEN 0 ELSE p_failed_attempts END,
                locked_until = CASE WHEN p_success THEN NULL ELSE p_locked_until END,
                last_login_at = CASE WHEN p_success THEN clock_timestamp() ELSE last_login_at END,
                updated_at = clock_timestamp()
            WHERE id = p_user_id;
        $$;

        DROP FUNCTION IF EXISTS identity.lookup_user_memberships(UUID);
        CREATE OR REPLACE FUNCTION identity.lookup_user_memberships(p_user_id UUID)
        RETURNS TABLE (
            membership_id UUID,
            tenant_id UUID,
            tenant_name VARCHAR,
            tenant_slug VARCHAR,
            organization_id UUID,
            role VARCHAR,
            status VARCHAR
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
            SELECT
                m.id AS membership_id,
                m.tenant_id,
                t.name AS tenant_name,
                t.slug AS tenant_slug,
                t.organization_id,
                m.role,
                m.status
            FROM identity.tenant_memberships m
            JOIN identity.tenants t ON t.id = m.tenant_id
            WHERE m.user_id = p_user_id
              AND m.status = 'active'
              AND t.status = 'active';
        $$;

        DROP FUNCTION IF EXISTS identity.lookup_user_membership(UUID, UUID);
        CREATE OR REPLACE FUNCTION identity.lookup_user_membership(p_user_id UUID, p_tenant_id UUID)
        RETURNS TABLE (
            membership_id UUID,
            tenant_id UUID,
            role VARCHAR,
            status VARCHAR,
            user_is_active BOOLEAN
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
            SELECT
                m.id AS membership_id,
                m.tenant_id,
                m.role,
                m.status,
                u.is_active AS user_is_active
            FROM identity.tenant_memberships m
            JOIN identity.users u ON u.id = m.user_id
            WHERE m.user_id = p_user_id
              AND m.tenant_id = p_tenant_id
            LIMIT 1;
        $$;

        DROP FUNCTION IF EXISTS identity.lookup_invitation_by_token_hash(VARCHAR);
        CREATE OR REPLACE FUNCTION identity.lookup_invitation_by_token_hash(p_token_hash VARCHAR)
        RETURNS TABLE (
            id UUID,
            tenant_id UUID,
            email VARCHAR,
            role VARCHAR,
            expires_at TIMESTAMPTZ,
            is_claimed BOOLEAN,
            is_revoked BOOLEAN
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
            SELECT
                id,
                tenant_id,
                email,
                role,
                expires_at,
                is_claimed,
                is_revoked
            FROM identity.user_invitations
            WHERE invitation_token_hash = p_token_hash
            LIMIT 1;
        $$;

        DROP FUNCTION IF EXISTS identity.claim_user_invitation(UUID, UUID);
        CREATE OR REPLACE FUNCTION identity.claim_user_invitation(p_invitation_id UUID, p_user_id UUID)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_updated INT;
        BEGIN
            UPDATE identity.user_invitations
            SET
                is_claimed = TRUE,
                claimed_at = clock_timestamp(),
                claimed_by_user_id = p_user_id
            WHERE id = p_invitation_id
              AND is_claimed = FALSE
              AND is_revoked = FALSE
              AND expires_at > clock_timestamp();
            GET DIAGNOSTICS v_updated = ROW_COUNT;
            RETURN v_updated > 0;
        END;
        $$;
        """
    )


def downgrade() -> None:
    # 1. Drop functions
    op.execute(
        """
        DROP FUNCTION IF EXISTS identity.claim_user_invitation(UUID, UUID);
        DROP FUNCTION IF EXISTS identity.lookup_invitation_by_token_hash(VARCHAR);
        DROP FUNCTION IF EXISTS identity.lookup_user_membership(UUID, UUID);
        DROP FUNCTION IF EXISTS identity.lookup_user_memberships(UUID);
        DROP FUNCTION IF EXISTS identity.record_user_login_attempt(UUID, INT, TIMESTAMPTZ, BOOLEAN);
        DROP FUNCTION IF EXISTS identity.lookup_user_for_auth(VARCHAR, UUID);
        DROP FUNCTION IF EXISTS identity.lookup_user_for_auth(VARCHAR);
        DROP FUNCTION IF EXISTS identity.record_api_key_last_used(UUID);
        DROP FUNCTION IF EXISTS identity.lookup_api_key_by_prefix(VARCHAR);
        """
    )

    # 2. Drop user_invitations
    op.drop_table("user_invitations", schema="identity")

    # 3. Drop tenant_memberships
    op.drop_table("tenant_memberships", schema="identity")
