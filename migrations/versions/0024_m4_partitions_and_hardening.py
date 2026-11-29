"""Migration 0024: Evidence Record Partitions & Runtime Ledger Privileges (M4).

Revision ID: 0024_m4_partitions_hardening
Revises: 0023_m3_authority_persistence
Create Date: 2026-11-27

Ensures:
1. Adds monthly partitions (2027_01..2027_03) and a DEFAULT catch-all partition
   for evidence.evidence_records so inserts outside 2026_11..2026_12 succeed cleanly.
2. Enforces least-privilege runtime grants on evidence.evidence_records partitions:
   proofrail_app retains SELECT + INSERT ONLY (UPDATE/DELETE blocked by trigger and grants).
3. Adds performance indexes for recovery, approvals, and verification dashboards.
"""

from alembic import op

revision = "0024_m4_partitions_hardening"
down_revision = "0023_m3_authority_persistence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS evidence.evidence_records_2027_01 PARTITION OF evidence.evidence_records
            FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');
        CREATE TABLE IF NOT EXISTS evidence.evidence_records_2027_02 PARTITION OF evidence.evidence_records
            FOR VALUES FROM ('2027-02-01 00:00:00+00') TO ('2027-03-01 00:00:00+00');
        CREATE TABLE IF NOT EXISTS evidence.evidence_records_2027_03 PARTITION OF evidence.evidence_records
            FOR VALUES FROM ('2027-03-01 00:00:00+00') TO ('2027-04-01 00:00:00+00');
        CREATE TABLE IF NOT EXISTS evidence.evidence_records_default PARTITION OF evidence.evidence_records DEFAULT;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE UPDATE, DELETE, TRUNCATE ON evidence.evidence_records FROM proofrail_app;
                GRANT SELECT, INSERT ON evidence.evidence_records TO proofrail_app;
                GRANT SELECT, INSERT ON evidence.evidence_records_2027_01,
                    evidence.evidence_records_2027_02,
                    evidence.evidence_records_2027_03,
                    evidence.evidence_records_default TO proofrail_app;
            END IF;
        END $$;

        CREATE INDEX IF NOT EXISTS ix_quarantined_entities_tenant_status
            ON recovery.quarantined_entities (tenant_id, status, quarantined_at DESC);
        CREATE INDEX IF NOT EXISTS ix_approval_requests_tenant_status
            ON approval.approval_requests (tenant_id, status, expires_at);
        CREATE INDEX IF NOT EXISTS ix_verification_probes_action_probe
            ON verification.verification_probes (action_id, probe_number);

        CREATE OR REPLACE FUNCTION execution.record_hitl_approval_authorization(
            p_tenant_id uuid,
            p_action_id uuid,
            p_approval_request_id uuid,
            p_deciding_user_id uuid
        )
        RETURNS text
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, approval, identity, public, pg_temp
        AS $$
        DECLARE
            v_action_rec record;
            v_req_rec record;
            v_approve_count int;
            v_reject_count int;
            v_canonical text;
            v_expected_digest text;
            v_nonce text;
            v_nonce_inserted int;
            v_reference text;
            v_key_id text := 'hitl-quorum-v1';
        BEGIN
            IF p_tenant_id IS NULL OR p_action_id IS NULL
               OR p_approval_request_id IS NULL OR p_deciding_user_id IS NULL THEN
                RAISE EXCEPTION 'tenant_id, action_id, approval_request_id, and deciding_user_id are required'
                    USING ERRCODE = 'null_value_not_allowed';
            END IF;

            SELECT id, tenant_id, action_type, target_system, request_fingerprint, status, expires_at
            INTO v_action_rec
            FROM execution.actions
            WHERE tenant_id = p_tenant_id AND id = p_action_id
            FOR UPDATE;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Action % does not exist in tenant %', p_action_id, p_tenant_id
                    USING ERRCODE = 'no_data_found';
            END IF;

            IF v_action_rec.status != 'PROPOSED' THEN
                RAISE EXCEPTION 'Action % in state % cannot be authorized via HITL approval',
                    p_action_id, v_action_rec.status
                    USING ERRCODE = 'check_violation';
            END IF;

            IF v_action_rec.expires_at IS NOT NULL AND v_action_rec.expires_at <= clock_timestamp() THEN
                RAISE EXCEPTION 'Action % execution window has expired', p_action_id
                    USING ERRCODE = 'check_violation';
            END IF;

            SELECT id, tenant_id, action_id, status, required_approvals, approver_roles, expires_at
            INTO v_req_rec
            FROM approval.approval_requests
            WHERE id = p_approval_request_id AND tenant_id = p_tenant_id AND action_id = p_action_id
            FOR UPDATE;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Approval request % not found for action %', p_approval_request_id, p_action_id
                    USING ERRCODE = 'no_data_found';
            END IF;

            IF v_req_rec.expires_at <= clock_timestamp() THEN
                RAISE EXCEPTION 'Approval request % has expired', p_approval_request_id
                    USING ERRCODE = 'check_violation';
            END IF;

            SELECT count(*)
            INTO v_reject_count
            FROM approval.approval_votes av
            WHERE av.approval_request_id = p_approval_request_id
              AND av.decision = 'REJECT';

            IF v_reject_count > 0 THEN
                RAISE EXCEPTION 'Approval request % has rejection votes', p_approval_request_id
                    USING ERRCODE = 'check_violation';
            END IF;

            SELECT count(DISTINCT av.user_id)
            INTO v_approve_count
            FROM approval.approval_votes av
            JOIN identity.users u ON u.id = av.user_id AND u.is_active = true
            JOIN identity.tenant_memberships tm
              ON tm.user_id = av.user_id AND tm.tenant_id = p_tenant_id AND tm.status = 'active'
            WHERE av.approval_request_id = p_approval_request_id
              AND av.decision = 'APPROVE'
              AND (
                  tm.role IN ('admin', 'org_admin')
                  OR tm.role = ANY(SELECT jsonb_array_elements_text(v_req_rec.approver_roles))
              );

            IF v_approve_count < v_req_rec.required_approvals THEN
                RAISE EXCEPTION 'HITL approval quorum not reached (% < %)',
                    v_approve_count, v_req_rec.required_approvals
                    USING ERRCODE = 'check_violation';
            END IF;

            v_canonical := 'action=authorize_action'
                || '|action_id=' || lower(p_action_id::text)
                || '|action_type=' || trim(v_action_rec.action_type)
                || '|request_fingerprint=' || trim(v_action_rec.request_fingerprint)
                || '|target_system=' || trim(v_action_rec.target_system)
                || '|tenant_id=' || lower(p_tenant_id::text);
            v_expected_digest := encode(public.digest(convert_to(v_canonical, 'UTF8'), 'sha256'), 'hex');

            v_nonce := 'hitl-' || replace(p_approval_request_id::text, '-', '') || '-' || replace(p_action_id::text, '-', '');
            INSERT INTO identity.consumed_assertion_nonces (nonce, action, caller_id, expires_at)
            VALUES (v_nonce, 'authorize_action', p_deciding_user_id, clock_timestamp() + interval '30 days')
            ON CONFLICT (nonce) DO NOTHING;
            GET DIAGNOSTICS v_nonce_inserted = ROW_COUNT;
            IF v_nonce_inserted = 0 THEN
                RAISE EXCEPTION 'HITL authorization nonce % already consumed', v_nonce
                    USING ERRCODE = 'unique_violation';
            END IF;

            v_reference := v_key_id || ':' || v_nonce;
            INSERT INTO execution.authorization_evidence (
                reference, tenant_id, action_id, nonce, key_id, caller_id, operation_digest, authorized_at
            ) VALUES (
                v_reference, p_tenant_id, p_action_id, v_nonce, v_key_id, p_deciding_user_id, v_expected_digest, clock_timestamp()
            );

            RETURN v_reference;
        END;
        $$;

        CREATE OR REPLACE FUNCTION execution.record_policy_auto_authorization(
            p_tenant_id uuid,
            p_action_id uuid,
            p_actor_id uuid,
            p_key_id text,
            p_exp bigint,
            p_nonce text,
            p_sig text
        )
        RETURNS text
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, identity, public, pg_temp
        AS $$
        DECLARE
            v_action_rec record;
            v_secret text;
            v_canonical text;
            v_expected_digest text;
            v_payload text;
            v_expected_sig text;
            v_sig_bytes bytea;
            v_expected_bytes bytea;
            v_diff int := 0;
            v_i int;
            v_now_epoch bigint;
            v_nonce_inserted int;
            v_reference text;
            v_effective_caller uuid;
            v_evidence_user_id uuid;
        BEGIN
            IF p_tenant_id IS NULL OR p_action_id IS NULL OR p_key_id IS NULL OR p_nonce IS NULL OR p_sig IS NULL THEN
                RAISE EXCEPTION 'Missing required policy auto-authorization arguments'
                    USING ERRCODE = 'null_value_not_allowed';
            END IF;

            IF p_sig !~ '^[0-9a-fA-F]{64}$' THEN
                RAISE EXCEPTION 'Malformed policy auto-authorization signature'
                    USING ERRCODE = 'data_exception';
            END IF;

            SELECT s.secret INTO v_secret
            FROM identity.internal_auth_secrets s
            WHERE s.key_id = p_key_id AND s.is_active = true;

            IF v_secret IS NULL THEN
                RAISE EXCEPTION 'Inactive or unknown internal key_id %', p_key_id
                    USING ERRCODE = 'insufficient_privilege';
            END IF;

            SELECT id, tenant_id, action_type, target_system, request_fingerprint, status, expires_at
            INTO v_action_rec
            FROM execution.actions
            WHERE tenant_id = p_tenant_id AND id = p_action_id
            FOR UPDATE;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Action % does not exist in tenant %', p_action_id, p_tenant_id
                    USING ERRCODE = 'no_data_found';
            END IF;

            IF v_action_rec.status != 'PROPOSED' THEN
                RAISE EXCEPTION 'Action % in state % cannot be auto-authorized', p_action_id, v_action_rec.status
                    USING ERRCODE = 'check_violation';
            END IF;

            IF v_action_rec.expires_at IS NOT NULL AND v_action_rec.expires_at <= clock_timestamp() THEN
                RAISE EXCEPTION 'Action % execution window has expired', p_action_id
                    USING ERRCODE = 'check_violation';
            END IF;

            v_now_epoch := floor(extract(epoch from clock_timestamp()))::bigint;
            IF v_now_epoch >= p_exp OR p_exp > (v_now_epoch + 60) THEN
                RAISE EXCEPTION 'Policy auto-authorization assertion expired or outside 60s window'
                    USING ERRCODE = 'check_violation';
            END IF;

            v_canonical := 'action=policy_auto'
                || '|action_id=' || lower(p_action_id::text)
                || '|action_type=' || trim(v_action_rec.action_type)
                || '|request_fingerprint=' || trim(v_action_rec.request_fingerprint)
                || '|target_system=' || trim(v_action_rec.target_system)
                || '|tenant_id=' || lower(p_tenant_id::text);
            v_expected_digest := encode(public.digest(convert_to(v_canonical, 'UTF8'), 'sha256'), 'hex');
            v_effective_caller := COALESCE(p_actor_id, '00000000-0000-0000-0000-000000000000'::uuid);

            v_payload := 'policy-auto-v1:' || p_key_id || ':' || lower(p_tenant_id::text)
                || ':' || lower(p_action_id::text) || ':' || lower(v_effective_caller::text)
                || ':' || p_exp::text || ':' || p_nonce || ':' || v_expected_digest;
            v_expected_sig := encode(
                public.hmac(convert_to(v_payload, 'UTF8'), convert_to(v_secret, 'UTF8'), 'sha256'),
                'hex'
            );
            v_sig_bytes := decode(lower(p_sig), 'hex');
            v_expected_bytes := decode(v_expected_sig, 'hex');
            FOR v_i IN 0..31 LOOP
                v_diff := v_diff | (get_byte(v_expected_bytes, v_i) # get_byte(v_sig_bytes, v_i));
            END LOOP;
            IF v_diff != 0 THEN
                RAISE EXCEPTION 'Invalid policy auto-authorization HMAC signature'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;

            SELECT id INTO v_evidence_user_id
            FROM identity.users
            WHERE id = p_actor_id AND tenant_id = p_tenant_id AND is_active = true;

            IF NOT FOUND THEN
                SELECT id INTO v_evidence_user_id
                FROM identity.users
                WHERE tenant_id = p_tenant_id AND email = 'policy-engine@internal.proofrail';
            END IF;

            IF v_evidence_user_id IS NULL THEN
                INSERT INTO identity.users (
                    id, tenant_id, email, full_name, role, is_active
                ) VALUES (
                    gen_random_uuid(),
                    p_tenant_id,
                    'policy-engine@internal.proofrail',
                    'Policy Auto-Authorizer',
                    'admin',
                    false
                )
                ON CONFLICT (tenant_id, email) DO NOTHING
                RETURNING id INTO v_evidence_user_id;

                IF v_evidence_user_id IS NULL THEN
                    SELECT id INTO v_evidence_user_id
                    FROM identity.users
                    WHERE tenant_id = p_tenant_id AND email = 'policy-engine@internal.proofrail';
                END IF;
            END IF;

            INSERT INTO identity.consumed_assertion_nonces (nonce, action, caller_id, expires_at)
            VALUES (p_nonce, 'policy_auto', v_evidence_user_id, to_timestamp(p_exp))
            ON CONFLICT (nonce) DO NOTHING;
            GET DIAGNOSTICS v_nonce_inserted = ROW_COUNT;
            IF v_nonce_inserted = 0 THEN
                RAISE EXCEPTION 'Policy auto-authorization nonce % already consumed', p_nonce
                    USING ERRCODE = 'unique_violation';
            END IF;

            v_reference := 'policy-auto:' || p_nonce;
            INSERT INTO execution.authorization_evidence (
                reference, tenant_id, action_id, nonce, key_id, caller_id, operation_digest, authorized_at
            ) VALUES (
                v_reference, p_tenant_id, p_action_id, p_nonce, 'policy-auto:' || p_key_id,
                v_evidence_user_id, v_expected_digest, clock_timestamp()
            );

            RETURN v_reference;
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                ALTER FUNCTION execution.record_hitl_approval_authorization(uuid, uuid, uuid, uuid) OWNER TO proofrail_migrator;
                ALTER FUNCTION execution.record_policy_auto_authorization(uuid, uuid, uuid, text, bigint, text, text) OWNER TO proofrail_migrator;
            END IF;
            REVOKE ALL ON FUNCTION execution.record_hitl_approval_authorization(uuid, uuid, uuid, uuid) FROM PUBLIC;
            REVOKE ALL ON FUNCTION execution.record_policy_auto_authorization(uuid, uuid, uuid, text, bigint, text, text) FROM PUBLIC;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT EXECUTE ON FUNCTION execution.record_hitl_approval_authorization(uuid, uuid, uuid, uuid) TO proofrail_app;
                GRANT EXECUTE ON FUNCTION execution.record_policy_auto_authorization(uuid, uuid, uuid, text, bigint, text, text) TO proofrail_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS execution.record_policy_auto_authorization(uuid, uuid, uuid, text, bigint, text, text);
        DROP FUNCTION IF EXISTS execution.record_hitl_approval_authorization(uuid, uuid, uuid, uuid);
        DROP INDEX IF EXISTS verification.ix_verification_probes_action_probe;
        DROP INDEX IF EXISTS approval.ix_approval_requests_tenant_status;
        DROP INDEX IF EXISTS recovery.ix_quarantined_entities_tenant_status;

        DROP TABLE IF EXISTS evidence.evidence_records_default;
        DROP TABLE IF EXISTS evidence.evidence_records_2027_03;
        DROP TABLE IF EXISTS evidence.evidence_records_2027_02;
        DROP TABLE IF EXISTS evidence.evidence_records_2027_01;
        """
    )
