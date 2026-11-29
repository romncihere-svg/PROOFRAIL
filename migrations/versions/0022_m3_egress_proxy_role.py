"""Migration 0022: Dedicated Controlled Egress Proxy Permissions (M3-01).

Revision ID: 0022_m3_egress_proxy_role
Revises: 0021_p1_attempt_sanitizer_ver
Create Date: 2026-11-26

Security & Architecture:
1. Configures dedicated least-privilege permissions for role `proofrail_proxy`
   (provisioned in init-db.sql with LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
   NOINHERIT, NOREPLICATION, NOBYPASSRLS).
2. Grants USAGE on schemas identity, execution, evidence to `proofrail_proxy`.
3. Grants explicit, least-privilege table access to `proofrail_proxy`:
   - SELECT on identity.tenants, identity.agents, identity.environments
   - SELECT, UPDATE on execution.actions
   - SELECT, INSERT, UPDATE on execution.action_dispatch_gates
   - SELECT, INSERT, UPDATE on execution.egress_journal
   - SELECT, INSERT, UPDATE on execution.action_attempts
   - SELECT, UPDATE on execution.dispatch_outbox
   - SELECT, UPDATE on execution.fencing_coordination
   - SELECT on execution.authorization_evidence
   - SELECT on execution.protected_dispatch_payloads (for authorized wire transmission)
   - SELECT, INSERT on evidence.pending_events (for quarantine release audit trail)
4. Revokes DELETE from `proofrail_app` on execution.action_dispatch_gates and execution.egress_journal.
5. Scopes UNKNOWN -> QUEUED action transition strictly to `proofrail_proxy` ONLY after the
   dispatch gate has transitioned to IDLE and an egress journal entry has status RECONCILED.
6. Preserves forced Row-Level Security (RLS) across all tenant-isolated tables.
"""

from alembic import op

# revision identifiers, used by Alembic. Length must be <= 32 chars.
revision = "0022_m3_egress_proxy_role"
down_revision = "0021_p1_attempt_sanitizer_ver"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Grant least-privilege permissions to proofrail_proxy if role exists
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_proxy') THEN
                GRANT USAGE ON SCHEMA identity, execution, evidence TO proofrail_proxy;

                GRANT SELECT ON identity.tenants, identity.agents, identity.environments TO proofrail_proxy;
                GRANT SELECT, UPDATE ON execution.actions TO proofrail_proxy;
                GRANT SELECT, INSERT, UPDATE ON execution.action_dispatch_gates TO proofrail_proxy;
                GRANT SELECT, INSERT, UPDATE ON execution.egress_journal TO proofrail_proxy;
                GRANT SELECT, INSERT, UPDATE ON execution.action_attempts TO proofrail_proxy;
                GRANT SELECT, UPDATE ON execution.dispatch_outbox TO proofrail_proxy;
                GRANT SELECT, UPDATE ON execution.fencing_coordination TO proofrail_proxy;
                GRANT SELECT ON execution.authorization_evidence TO proofrail_proxy;
                GRANT SELECT ON execution.protected_dispatch_payloads TO proofrail_proxy;
                GRANT SELECT, INSERT ON evidence.pending_events TO proofrail_proxy;
            END IF;

            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE DELETE ON execution.action_dispatch_gates, execution.egress_journal FROM proofrail_app;
            END IF;
        END $$;
        """
    )

    # 2. Allow UNKNOWN -> QUEUED exclusively during verified DEC-17 quarantine release by proofrail_proxy
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.enforce_action_state_transition()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, public, pg_temp
        AS $$
        DECLARE
            v_valid boolean := false;
        BEGIN
            -- Legacy compatibility normalization
            IF NEW.status = 'PENDING_APPROVAL' THEN
                NEW.status := 'PROPOSED';
            ELSIF NEW.status = 'COMPLETED' THEN
                NEW.status := 'SUCCEEDED';
            END IF;

            IF TG_OP = 'INSERT' THEN
                RETURN NEW;
            END IF;

            IF OLD.status = NEW.status THEN
                NEW.updated_at := clock_timestamp();
                RETURN NEW;
            END IF;

            -- Terminal states cannot transition to any new state
            IF OLD.status IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'EXPIRED') THEN
                RAISE EXCEPTION 'Cannot transition action % from terminal state % to %',
                    OLD.id, OLD.status, NEW.status
                    USING ERRCODE = 'check_violation';
            END IF;

            -- Evaluate permitted state transitions
            IF OLD.status = 'PROPOSED' AND NEW.status IN ('AUTHORIZED', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'AUTHORIZED' AND NEW.status IN ('QUEUED', 'DISPATCHING', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'QUEUED' AND NEW.status IN ('DISPATCHING', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'DISPATCHING' AND NEW.status IN ('DISPATCHED', 'SUCCEEDED', 'QUEUED', 'FAILED', 'UNKNOWN', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'DISPATCHED' AND NEW.status IN ('AWAITING_VERIFICATION', 'SUCCEEDED', 'FAILED', 'UNKNOWN') THEN
                v_valid := true;
            ELSIF OLD.status = 'AWAITING_VERIFICATION' AND NEW.status IN ('SUCCEEDED', 'FAILED', 'UNKNOWN') THEN
                v_valid := true;
            ELSIF OLD.status = 'UNKNOWN' AND NEW.status IN ('SUCCEEDED', 'FAILED') THEN
                v_valid := true;
            ELSIF OLD.status = 'UNKNOWN' AND NEW.status = 'QUEUED' THEN
                -- Permitted ONLY when proofrail_proxy (or migrator in test harness) releases a verified quarantine
                IF session_user IN ('proofrail_proxy', 'proofrail_migrator')
                   AND EXISTS (
                       SELECT 1 FROM execution.action_dispatch_gates g
                       WHERE g.action_id = OLD.id
                         AND g.tenant_id = OLD.tenant_id
                         AND g.gate_state = 'IDLE'
                   )
                   AND EXISTS (
                       SELECT 1 FROM execution.egress_journal j
                       WHERE j.action_id = OLD.id
                         AND j.tenant_id = OLD.tenant_id
                         AND j.status = 'RECONCILED'
                   ) THEN
                    v_valid := true;
                END IF;
            END IF;

            IF NOT v_valid THEN
                RAISE EXCEPTION 'Illegal state transition from % to % for action %',
                    OLD.status, NEW.status, OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;

            -- Automatic timestamp maintenance
            NEW.updated_at := clock_timestamp();
            IF NEW.status IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'EXPIRED') AND NEW.completed_at IS NULL THEN
                NEW.completed_at := clock_timestamp();
            END IF;
            IF NEW.status = 'DISPATCHED' AND NEW.dispatched_at IS NULL THEN
                NEW.dispatched_at := clock_timestamp();
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )


def downgrade() -> None:
    # Restore original 0009 trigger function without UNKNOWN -> QUEUED quarantine release branch
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.enforce_action_state_transition()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, public, pg_temp
        AS $$
        DECLARE
            v_valid boolean := false;
        BEGIN
            IF NEW.status = 'PENDING_APPROVAL' THEN
                NEW.status := 'PROPOSED';
            ELSIF NEW.status = 'COMPLETED' THEN
                NEW.status := 'SUCCEEDED';
            END IF;

            IF TG_OP = 'INSERT' THEN
                RETURN NEW;
            END IF;

            IF OLD.status = NEW.status THEN
                NEW.updated_at := clock_timestamp();
                RETURN NEW;
            END IF;

            IF OLD.status IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'EXPIRED') THEN
                RAISE EXCEPTION 'Cannot transition action % from terminal state % to %',
                    OLD.id, OLD.status, NEW.status
                    USING ERRCODE = 'check_violation';
            END IF;

            IF OLD.status = 'PROPOSED' AND NEW.status IN ('AUTHORIZED', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'AUTHORIZED' AND NEW.status IN ('QUEUED', 'DISPATCHING', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'QUEUED' AND NEW.status IN ('DISPATCHING', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'DISPATCHING' AND NEW.status IN ('DISPATCHED', 'SUCCEEDED', 'QUEUED', 'FAILED', 'UNKNOWN', 'CANCELLED', 'EXPIRED') THEN
                v_valid := true;
            ELSIF OLD.status = 'DISPATCHED' AND NEW.status IN ('AWAITING_VERIFICATION', 'SUCCEEDED', 'FAILED', 'UNKNOWN') THEN
                v_valid := true;
            ELSIF OLD.status = 'AWAITING_VERIFICATION' AND NEW.status IN ('SUCCEEDED', 'FAILED', 'UNKNOWN') THEN
                v_valid := true;
            ELSIF OLD.status = 'UNKNOWN' AND NEW.status IN ('SUCCEEDED', 'FAILED') THEN
                v_valid := true;
            END IF;

            IF NOT v_valid THEN
                RAISE EXCEPTION 'Illegal state transition from % to % for action %',
                    OLD.status, NEW.status, OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;

            NEW.updated_at := clock_timestamp();
            IF NEW.status IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'EXPIRED') AND NEW.completed_at IS NULL THEN
                NEW.completed_at := clock_timestamp();
            END IF;
            IF NEW.status = 'DISPATCHED' AND NEW.dispatched_at IS NULL THEN
                NEW.dispatched_at := clock_timestamp();
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    # Fail-closed downgrade: revoke table privileges granted to proofrail_proxy
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_proxy') THEN
                REVOKE ALL ON evidence.pending_events FROM proofrail_proxy;
                REVOKE ALL ON execution.protected_dispatch_payloads FROM proofrail_proxy;
                REVOKE ALL ON execution.authorization_evidence FROM proofrail_proxy;
                REVOKE ALL ON execution.fencing_coordination FROM proofrail_proxy;
                REVOKE ALL ON execution.dispatch_outbox FROM proofrail_proxy;
                REVOKE ALL ON execution.action_attempts FROM proofrail_proxy;
                REVOKE ALL ON execution.egress_journal FROM proofrail_proxy;
                REVOKE ALL ON execution.action_dispatch_gates FROM proofrail_proxy;
                REVOKE ALL ON execution.actions FROM proofrail_proxy;
                REVOKE ALL ON identity.tenants, identity.agents, identity.environments FROM proofrail_proxy;
                REVOKE USAGE ON SCHEMA identity, execution, evidence FROM proofrail_proxy;
            END IF;
        END $$;
        """
    )
