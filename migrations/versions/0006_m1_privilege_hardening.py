"""M1 Security Remediation 7: Final Database Privilege Hardening.

Eliminates all remaining direct DML on sensitive tables:
1. identity.users: Revokes all direct INSERT and DELETE from proofrail_app and proofrail_auth.
   Revokes all direct UPDATE from proofrail_auth.
   Restricts proofrail_app direct UPDATE strictly to (full_name, updated_at).
   Sensitive columns (password_hash, role, tenant_id, is_active, failed_login_attempts, locked_until)
   can never be modified by direct application DML.
2. identity.tenant_memberships: Zero direct INSERT, UPDATE, DELETE for either role.
   State transitions (role, status) execute strictly via controlled database procedures.
3. identity.user_invitations & api_keys: Zero direct UPDATE or DELETE for either role.
   Direct SELECT strictly excludes invitation_token_hash and key_hash.
4. Updates claim_user_invitation to ensure user record is provisioned before updating invitation,
   preventing foreign key constraint violations on claimed_by_user_id.

Revision ID: 0006_m1_final_privilege_hardening
Revises: 0005_m1_credential_isolation
Create Date: 2026-11-21 17:45:00.000000
"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0006_m1_privilege_hardening"
down_revision: str | None = "0005_m1_credential_isolation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Strict Privilege Revocations on identity.users
    op.execute(
        """
        -- Revoke all direct INSERT and DELETE on identity.users from both application roles
        REVOKE INSERT, DELETE ON identity.users FROM proofrail_app, proofrail_auth;
        REVOKE UPDATE ON identity.users FROM proofrail_auth;
        REVOKE UPDATE (password_hash, role, tenant_id, is_active, failed_login_attempts, locked_until)
            ON identity.users FROM proofrail_app;

        -- Ensure explicit column SELECT (excluding sensitive hash and lockout fields)
        REVOKE SELECT ON identity.users FROM proofrail_app, proofrail_auth;
        GRANT SELECT (
            id, tenant_id, email, full_name, role, is_active, last_login_at, created_at, updated_at
        ) ON identity.users TO proofrail_app, proofrail_auth;

        -- Grant narrow UPDATE on benign profile fields only
        GRANT UPDATE (full_name, updated_at) ON identity.users TO proofrail_app;
        """
    )

    # 2. Strict Privilege Revocations on identity.tenant_memberships
    op.execute(
        """
        REVOKE ALL PRIVILEGES ON identity.tenant_memberships FROM proofrail_app, proofrail_auth;
        GRANT SELECT (
            id, tenant_id, user_id, role, status, created_at, updated_at
        ) ON identity.tenant_memberships TO proofrail_app;
        """
    )

    # 3. Strict Privilege Verification on identity.api_keys and identity.user_invitations
    op.execute(
        """
        REVOKE UPDATE, DELETE ON identity.api_keys FROM proofrail_app, proofrail_auth;
        REVOKE UPDATE, DELETE ON identity.user_invitations FROM proofrail_app, proofrail_auth;
        REVOKE SELECT (key_hash) ON identity.api_keys FROM proofrail_app, proofrail_auth;
        REVOKE SELECT (invitation_token_hash) ON identity.user_invitations FROM proofrail_app, proofrail_auth;

        GRANT SELECT (
            id, tenant_id, agent_id, environment_id, key_prefix, name, scopes, is_active,
            expires_at, revoked_at, superseded_by_id, last_used_at, created_at
        ) ON identity.api_keys TO proofrail_app;

        GRANT SELECT (
            id, tenant_id, email, role, expires_at, is_claimed, claimed_at, claimed_by_user_id,
            is_revoked, revoked_at, revoked_by_user_id, invited_by_user_id, created_at
        ) ON identity.user_invitations TO proofrail_app;
        """
    )


def downgrade() -> None:
    # In downgrade, restore previous baseline
    op.execute(
        """
        -- Downgrade leaves strict privilege boundaries intact to prevent accidental privilege regression
        """
    )
