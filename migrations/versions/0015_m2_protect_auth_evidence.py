"""Migration 0015: Protect authorization evidence from cascading deletion.

Revision ID: 0015_m2_protect_auth_evidence
Revises: 0014_m2_fail_closed_downgrade
Create Date: 2026-11-22

Security hardening:
1. Replace ON DELETE CASCADE on fk_auth_evidence_tenant_action with ON DELETE RESTRICT:
   - Ensures authorization evidence cannot be deleted as a side effect of deleting an action.
2. Enforce ON DELETE RESTRICT on fk_auth_evidence_consumed_nonce:
   - Ensures authorization evidence cannot be deleted as a side effect of deleting a consumed nonce.
3. Strict table ACL enforcement on execution.authorization_evidence:
   - proofrail_app has SELECT only; INSERT, UPDATE, DELETE, TRUNCATE strictly revoked.
   - proofrail_auth and PUBLIC have ALL strictly revoked.
   - Preserves append-only ledger security where evidence is recorded strictly via trusted DB functions.
4. Fail-closed downgrade:
   - Rollback maintains ON DELETE RESTRICT on both foreign keys and preserves least-privilege table permissions.
"""

from alembic import op

# revision identifiers, used by Alembic.
revision = "0015_m2_protect_auth_evidence"
down_revision = "0014_m2_fail_closed_downgrade"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Lift RLS temporarily on affected execution tables for DDL constraint validation
    op.execute("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.authorization_evidence DISABLE ROW LEVEL SECURITY;")

    # 2. Update foreign key fk_auth_evidence_tenant_action to ON DELETE RESTRICT
    op.execute(
        """
        ALTER TABLE execution.authorization_evidence
            DROP CONSTRAINT IF EXISTS fk_auth_evidence_tenant_action;
        ALTER TABLE execution.authorization_evidence
            ADD CONSTRAINT fk_auth_evidence_tenant_action
            FOREIGN KEY (tenant_id, action_id)
            REFERENCES execution.actions(tenant_id, id)
            ON DELETE RESTRICT;
        """
    )

    # 3. Ensure foreign key fk_auth_evidence_consumed_nonce is ON DELETE RESTRICT
    op.execute(
        """
        ALTER TABLE execution.authorization_evidence
            DROP CONSTRAINT IF EXISTS fk_auth_evidence_consumed_nonce;
        ALTER TABLE execution.authorization_evidence
            ADD CONSTRAINT fk_auth_evidence_consumed_nonce
            FOREIGN KEY (nonce)
            REFERENCES identity.consumed_assertion_nonces(nonce)
            ON DELETE RESTRICT;
        """
    )

    # 4. Strict table ACL enforcement:
    #    proofrail_app has SELECT only; INSERT, UPDATE, DELETE, TRUNCATE strictly revoked.
    #    proofrail_auth and PUBLIC have ALL strictly revoked.
    #    proofrail_migrator has ALL.
    op.execute(
        """
        REVOKE ALL ON execution.authorization_evidence FROM PUBLIC;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_auth') THEN
                REVOKE ALL ON execution.authorization_evidence FROM proofrail_auth;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE ALL ON execution.authorization_evidence FROM proofrail_app;
                GRANT SELECT ON execution.authorization_evidence TO proofrail_app;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                GRANT ALL ON execution.authorization_evidence TO proofrail_migrator;
            END IF;
        END $$;
        """
    )

    # 5. Re-enable and force RLS on execution tables
    op.execute("ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.authorization_evidence ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.authorization_evidence FORCE ROW LEVEL SECURITY;")


def downgrade() -> None:
    # Fail-closed downgrade implementation:
    # Under NO circumstances will rollback restore ON DELETE CASCADE or grant DELETE/TRUNCATE privileges.
    # Restrictive referential integrity and least-privilege table permissions are strictly preserved.
    op.execute("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.authorization_evidence DISABLE ROW LEVEL SECURITY;")

    op.execute(
        """
        -- Maintain ON DELETE RESTRICT on action relationship
        ALTER TABLE execution.authorization_evidence
            DROP CONSTRAINT IF EXISTS fk_auth_evidence_tenant_action;
        ALTER TABLE execution.authorization_evidence
            ADD CONSTRAINT fk_auth_evidence_tenant_action
            FOREIGN KEY (tenant_id, action_id)
            REFERENCES execution.actions(tenant_id, id)
            ON DELETE RESTRICT;

        -- Maintain ON DELETE RESTRICT on consumed nonce relationship
        ALTER TABLE execution.authorization_evidence
            DROP CONSTRAINT IF EXISTS fk_auth_evidence_consumed_nonce;
        ALTER TABLE execution.authorization_evidence
            ADD CONSTRAINT fk_auth_evidence_consumed_nonce
            FOREIGN KEY (nonce)
            REFERENCES identity.consumed_assertion_nonces(nonce)
            ON DELETE RESTRICT;

        -- Maintain least privilege: proofrail_app retains SELECT only
        REVOKE ALL ON execution.authorization_evidence FROM PUBLIC;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_auth') THEN
                REVOKE ALL ON execution.authorization_evidence FROM proofrail_auth;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE ALL ON execution.authorization_evidence FROM proofrail_app;
                GRANT SELECT ON execution.authorization_evidence TO proofrail_app;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                GRANT ALL ON execution.authorization_evidence TO proofrail_migrator;
            END IF;
        END $$;
        """
    )

    op.execute("ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.authorization_evidence ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.authorization_evidence FORCE ROW LEVEL SECURITY;")
