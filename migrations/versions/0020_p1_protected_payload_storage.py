"""Migration 0020: Dedicated Protected Dispatch Storage Boundary & Sanitizer Versioning (P1-03).

Revision ID: 0020_p1_protected_payload
Revises: 0019_p1_fingerprint_version
Create Date: 2026-11-25

Security & Architecture:
1. Creates dedicated protected storage table `execution.protected_dispatch_payloads`
   storing raw execution payloads and raw expected outcomes behind a dedicated
   least-privilege dispatch role boundary (`proofrail_dispatcher`).
2. Revokes SELECT on `protected_dispatch_payloads` from `proofrail_app`. The ordinary
   application role cannot retrieve raw execution payloads under any circumstance.
3. Enforces and forces Row-Level Security (RLS) on `protected_dispatch_payloads`.
4. Grants SELECT on `protected_dispatch_payloads` exclusively to `proofrail_dispatcher`
   (NOBYPASSRLS, strict tenant isolation enforced).
5. Drops raw `payload` column from `execution.dispatch_outbox`, eliminating raw payload
   exposure to ordinary outbox reads while preserving outbox metadata and state tracking.
6. Adds `sanitizer_version` and `sanitized_expected_outcome` to `execution.actions`.
7. Non-destructively preserves historical raw expected outcomes in `protected_dispatch_payloads`,
   then recursively sanitizes historical expected outcomes, failure metadata, error summaries,
   and action attempt records across the database.
8. Downgrade strictly fails closed to prevent exposing protected raw dispatch payloads.
"""

import json

import sqlalchemy as sa
from alembic import context, op

from proofrail.core.sanitizer import sanitize_payload, sanitize_text

# revision identifiers, used by Alembic. Length must be <= 32 chars.
revision = "0020_p1_protected_payload"
down_revision = "0019_p1_fingerprint_version"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0. Fail closed on offline execution: migration requires online Python backfill
    # to guarantee that historical raw credentials in sanitized_payload and metadata are redacted.
    if context.is_offline_mode():
        raise RuntimeError(
            "Migration 0020 requires online database execution to perform recursive payload "
            "and metadata sanitization. Offline SQL generation is disabled to prevent "
            "leaving historical credentials unredacted in database tables. "
            "Operators must execute this migration online with live database connectivity."
        )

    # 1. Add sanitizer_version and sanitized_expected_outcome columns to execution.actions
    op.execute(
        """
        ALTER TABLE execution.actions
            ADD COLUMN IF NOT EXISTS sanitizer_version INTEGER NOT NULL DEFAULT 1,
            ADD COLUMN IF NOT EXISTS sanitized_expected_outcome JSONB NOT NULL DEFAULT '{}'::jsonb;
        """
    )

    # 2. Create execution.protected_dispatch_payloads table
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS execution.protected_dispatch_payloads (
            tenant_id UUID NOT NULL,
            action_id UUID NOT NULL,
            raw_payload JSONB NOT NULL,
            raw_expected_outcome JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            CONSTRAINT pk_protected_dispatch_payloads PRIMARY KEY (tenant_id, action_id),
            CONSTRAINT fk_protected_dispatch_payloads_tenant_action
                FOREIGN KEY (tenant_id, action_id)
                REFERENCES execution.actions (tenant_id, id)
                ON DELETE CASCADE
        );
        """
    )

    # 3. Enforce and force RLS on protected_dispatch_payloads
    op.execute(
        """
        ALTER TABLE execution.protected_dispatch_payloads ENABLE ROW LEVEL SECURITY;
        ALTER TABLE execution.protected_dispatch_payloads FORCE ROW LEVEL SECURITY;

        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_policies
                WHERE schemaname = 'execution'
                  AND tablename = 'protected_dispatch_payloads'
                  AND policyname = 'tenant_isolation_protected_dispatch_payloads'
            ) THEN
                CREATE POLICY tenant_isolation_protected_dispatch_payloads
                    ON execution.protected_dispatch_payloads
                    FOR ALL
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
            END IF;
        END $$;
        """
    )

    # 4. Configure least-privilege table permissions
    op.execute(
        """
        REVOKE ALL ON execution.protected_dispatch_payloads FROM PUBLIC;

        -- proofrail_app CANNOT SELECT; only INSERT (during proposal) and DELETE (on cascade/cleanup)
        GRANT INSERT, DELETE ON execution.protected_dispatch_payloads TO proofrail_app;
        REVOKE SELECT, UPDATE ON execution.protected_dispatch_payloads FROM proofrail_app;

        -- proofrail_migrator administrative privileges
        GRANT SELECT, INSERT, UPDATE, DELETE ON execution.protected_dispatch_payloads TO proofrail_migrator;

        -- Grant usage and select to proofrail_dispatcher if role exists
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_dispatcher') THEN
                GRANT USAGE ON SCHEMA execution TO proofrail_dispatcher;
                GRANT USAGE ON SCHEMA identity TO proofrail_dispatcher;
                GRANT SELECT ON execution.protected_dispatch_payloads TO proofrail_dispatcher;
            END IF;
        END $$;
        """
    )

    # Temporarily lift RLS for migration backfill across all tenants
    op.execute("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.dispatch_outbox DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.protected_dispatch_payloads DISABLE ROW LEVEL SECURITY;")

    # 5. Migrate existing raw payloads and raw expected outcomes into protected_dispatch_payloads
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'execution' AND table_name = 'dispatch_outbox' AND column_name = 'payload'
            ) THEN
                INSERT INTO execution.protected_dispatch_payloads (tenant_id, action_id, raw_payload, raw_expected_outcome)
                SELECT a.tenant_id, a.id, COALESCE(o.payload, a.sanitized_payload), a.expected_outcome
                FROM execution.actions a
                LEFT JOIN execution.dispatch_outbox o ON o.tenant_id = a.tenant_id AND o.action_id = a.id
                ON CONFLICT (tenant_id, action_id) DO NOTHING;

                ALTER TABLE execution.dispatch_outbox DROP COLUMN payload;
            ELSE
                INSERT INTO execution.protected_dispatch_payloads (tenant_id, action_id, raw_payload, raw_expected_outcome)
                SELECT a.tenant_id, a.id, a.sanitized_payload, a.expected_outcome
                FROM execution.actions a
                ON CONFLICT (tenant_id, action_id) DO NOTHING;
            END IF;
        END $$;
        """
    )

    # 6. Backfill historical sensitive data using deterministic recursive sanitizer v1
    bind = op.get_bind()
    if bind is not None and not context.is_offline_mode():
        # A. Backfill execution.actions: sanitized_payload, expected_outcome, sanitized_expected_outcome, error_summary, failure_metadata
        actions = bind.execute(
            sa.text(
                "SELECT id, tenant_id, sanitized_payload, expected_outcome, error_summary, failure_metadata "
                "FROM execution.actions"
            )
        ).fetchall()
        for act in actions:
            raw_payload = (
                act.sanitized_payload
                if isinstance(act.sanitized_payload, dict)
                else (json.loads(act.sanitized_payload) if act.sanitized_payload else {})
            )
            clean_payload = sanitize_payload(raw_payload)

            raw_expected = (
                act.expected_outcome
                if isinstance(act.expected_outcome, dict)
                else (json.loads(act.expected_outcome) if act.expected_outcome else {})
            )
            clean_expected = sanitize_payload(raw_expected)
            clean_err = sanitize_text(act.error_summary) if act.error_summary else None
            raw_meta = (
                act.failure_metadata
                if isinstance(act.failure_metadata, dict)
                else (json.loads(act.failure_metadata) if act.failure_metadata else None)
            )
            clean_meta = sanitize_payload(raw_meta) if raw_meta is not None else None

            bind.execute(
                sa.text(
                    "UPDATE execution.actions "
                    "SET sanitized_payload = CAST(:clean_payload AS JSONB), "
                    "    expected_outcome = CAST(:clean_expected AS JSONB), "
                    "    sanitized_expected_outcome = CAST(:clean_expected AS JSONB), "
                    "    sanitizer_version = 1, "
                    "    error_summary = :clean_err, "
                    "    failure_metadata = CAST(:clean_meta AS JSONB) "
                    "WHERE id = :id AND tenant_id = :tenant_id"
                ),
                {
                    "id": act.id,
                    "tenant_id": act.tenant_id,
                    "clean_payload": json.dumps(clean_payload),
                    "clean_expected": json.dumps(clean_expected),
                    "clean_err": clean_err,
                    "clean_meta": json.dumps(clean_meta) if clean_meta is not None else None,
                },
            )

        # B. Backfill execution.action_attempts: sanitized_response, sanitized_request, sanitized_request_headers, sanitized_response_headers, error_message
        attempts = bind.execute(
            sa.text(
                "SELECT id, tenant_id, sanitized_response, sanitized_request, sanitized_request_headers, sanitized_response_headers, error_message "
                "FROM execution.action_attempts"
            )
        ).fetchall()
        for att in attempts:
            raw_resp = (
                att.sanitized_response
                if isinstance(att.sanitized_response, dict)
                else (json.loads(att.sanitized_response) if att.sanitized_response else None)
            )
            clean_resp = sanitize_payload(raw_resp) if raw_resp is not None else None

            raw_req = (
                att.sanitized_request
                if isinstance(att.sanitized_request, dict)
                else (json.loads(att.sanitized_request) if att.sanitized_request else None)
            )
            clean_req = sanitize_payload(raw_req) if raw_req is not None else None

            raw_req_h = (
                att.sanitized_request_headers
                if isinstance(att.sanitized_request_headers, dict)
                else (
                    json.loads(att.sanitized_request_headers)
                    if att.sanitized_request_headers
                    else None
                )
            )
            clean_req_h = sanitize_payload(raw_req_h) if raw_req_h is not None else None

            raw_resp_h = (
                att.sanitized_response_headers
                if isinstance(att.sanitized_response_headers, dict)
                else (
                    json.loads(att.sanitized_response_headers)
                    if att.sanitized_response_headers
                    else None
                )
            )
            clean_resp_h = sanitize_payload(raw_resp_h) if raw_resp_h is not None else None

            clean_att_err = sanitize_text(att.error_message) if att.error_message else None

            bind.execute(
                sa.text(
                    "UPDATE execution.action_attempts "
                    "SET sanitized_response = CAST(:clean_resp AS JSONB), "
                    "    sanitized_request = CAST(:clean_req AS JSONB), "
                    "    sanitized_request_headers = CAST(:clean_req_h AS JSONB), "
                    "    sanitized_response_headers = CAST(:clean_resp_h AS JSONB), "
                    "    error_message = :clean_err "
                    "WHERE id = :id AND tenant_id = :tenant_id"
                ),
                {
                    "id": att.id,
                    "tenant_id": att.tenant_id,
                    "clean_resp": json.dumps(clean_resp) if clean_resp is not None else None,
                    "clean_req": json.dumps(clean_req) if clean_req is not None else None,
                    "clean_req_h": json.dumps(clean_req_h) if clean_req_h is not None else None,
                    "clean_resp_h": json.dumps(clean_resp_h) if clean_resp_h is not None else None,
                    "clean_err": clean_att_err,
                },
            )

        # C. Backfill execution.dispatch_outbox: error_summary
        outboxes = bind.execute(
            sa.text(
                "SELECT id, tenant_id, error_summary "
                "FROM execution.dispatch_outbox "
                "WHERE error_summary IS NOT NULL"
            )
        ).fetchall()
        for out in outboxes:
            clean_out_err = sanitize_text(out.error_summary) if out.error_summary else None
            bind.execute(
                sa.text(
                    "UPDATE execution.dispatch_outbox "
                    "SET error_summary = :clean_err "
                    "WHERE id = :id AND tenant_id = :tenant_id"
                ),
                {
                    "id": out.id,
                    "tenant_id": out.tenant_id,
                    "clean_err": clean_out_err,
                },
            )

    # Re-enable and force RLS on all tables
    op.execute("ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.dispatch_outbox ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.dispatch_outbox FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.protected_dispatch_payloads ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.protected_dispatch_payloads FORCE ROW LEVEL SECURITY;")


def downgrade() -> None:
    """Fail-closed downgrade: refuses to restore raw payloads to ordinary storage.

    Reversing this security migration by restoring raw payloads to execution.dispatch_outbox
    or dropping execution.protected_dispatch_payloads would expose protected raw execution
    payloads and raw expected outcomes to ordinary application roles (proofrail_app).
    Therefore, downgrade explicitly fails closed: it strictly refuses to copy raw payloads back
    into ordinary application-accessible tables and strictly preserves the protected storage table
    and its least-privilege role boundaries.
    """
    op.execute(
        """
        -- Fail closed: protected raw payloads are NEVER copied back into execution.dispatch_outbox.
        -- execution.protected_dispatch_payloads is preserved behind the proofrail_dispatcher boundary.
        -- Drop only the auxiliary columns on execution.actions.
        ALTER TABLE execution.actions
            DROP COLUMN IF EXISTS sanitizer_version,
            DROP COLUMN IF EXISTS sanitized_expected_outcome;
        """
    )
