"""M2 Authorization Evidence Trust Boundary & Non-Cascading Retention

Revision ID: 0012_m2_auth_trust_boundary
Revises: 0011_m2_child_integrity
Create Date: 2026-11-22

Security hardening:
1. Revoke direct INSERT on execution.authorization_evidence from proofrail_app.
2. Implement trusted execution.record_authorization_evidence() database function:
   - Validates HMAC cryptographic assertion, expiry, replay, caller role, and tenant boundary via M1 stored procedure.
   - Computes canonical operation digest directly from the database action row to eliminate caller tampering.
   - Cross-checks identity.consumed_assertion_nonces for actual action and caller.
   - Atomically creates immutable evidence record in execution.authorization_evidence.
3. Update foreign key relationship on execution.authorization_evidence(nonce) to ON DELETE RESTRICT:
   - Prevents nonce purge/cleanup from cascading or deleting authorization evidence.
4. Implement execution.purge_expired_consumed_nonces() retention policy:
   - Preserves nonces referenced by execution.authorization_evidence for full audit lifetime.
5. Strengthen execution.protect_action_authorization_ref trigger to fail closed:
   - Prohibits transitioning to AUTHORIZED with a NULL authorization_ref.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0012_m2_auth_trust_boundary"
down_revision: str | None = "0011_m2_child_integrity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Lift RLS temporarily for DDL changes
    op.execute("ALTER TABLE execution.authorization_evidence DISABLE ROW LEVEL SECURITY;")

    # 2. Revoke direct INSERT, UPDATE, DELETE on authorization_evidence from proofrail_app
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE INSERT, UPDATE, DELETE ON execution.authorization_evidence FROM proofrail_app;
                GRANT SELECT ON execution.authorization_evidence TO proofrail_app;
            END IF;
        END $$;
        """
    )

    # 3. Update FK constraint on nonce from ON DELETE CASCADE to ON DELETE RESTRICT
    op.execute(
        """
        ALTER TABLE execution.authorization_evidence
            DROP CONSTRAINT IF EXISTS authorization_evidence_nonce_fkey;
        ALTER TABLE execution.authorization_evidence
            DROP CONSTRAINT IF EXISTS fk_auth_evidence_consumed_nonce;
        ALTER TABLE execution.authorization_evidence
            ADD CONSTRAINT fk_auth_evidence_consumed_nonce
            FOREIGN KEY (nonce) REFERENCES identity.consumed_assertion_nonces(nonce)
            ON DELETE RESTRICT;
        """
    )

    # 4. Implement execution.purge_expired_consumed_nonces() retention policy procedure
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.purge_expired_consumed_nonces(
            p_retention_window interval DEFAULT interval '7 days'
        )
        RETURNS bigint
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, identity, public, pg_temp
        AS $$
        DECLARE
            v_deleted_count bigint;
        BEGIN
            -- Delete expired consumed nonces only if NOT referenced by execution.authorization_evidence
            DELETE FROM identity.consumed_assertion_nonces can
            WHERE can.expires_at < (clock_timestamp() - p_retention_window)
              AND NOT EXISTS (
                  SELECT 1 FROM execution.authorization_evidence ae
                  WHERE ae.nonce = can.nonce
              );
            GET DIAGNOSTICS v_deleted_count = ROW_COUNT;
            RETURN v_deleted_count;
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                ALTER FUNCTION execution.purge_expired_consumed_nonces(interval) OWNER TO proofrail_migrator;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT EXECUTE ON FUNCTION execution.purge_expired_consumed_nonces(interval) TO proofrail_app;
            END IF;
        END $$;
        """
    )

    # 5. Implement execution.record_authorization_evidence() trusted database function
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.record_authorization_evidence(
            p_tenant_id uuid,
            p_action_id uuid,
            p_auth_token text,
            p_operation_digest text DEFAULT NULL
        )
        RETURNS text
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, identity, public, pg_temp
        AS $$
        DECLARE
            v_action_rec record;
            v_canonical text;
            v_expected_digest text;
            v_payload text;
            v_parts text[];
            v_key_id text;
            v_caller_id uuid;
            v_target_tenant_id uuid;
            v_token_action text;
            v_token_digest text;
            v_nonce text;
            v_consumed_action text;
            v_consumed_caller_id uuid;
            v_reference text;
        BEGIN
            -- 1. Validate inputs
            IF p_tenant_id IS NULL OR p_action_id IS NULL THEN
                RAISE EXCEPTION 'tenant_id and action_id must not be null'
                    USING ERRCODE = 'null_value_not_allowed';
            END IF;
            IF p_auth_token IS NULL OR trim(p_auth_token) = '' THEN
                RAISE EXCEPTION 'auth_token must not be empty'
                    USING ERRCODE = 'null_value_not_allowed';
            END IF;

            -- 2. Validate action existence, tenant ownership, and state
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
                RAISE EXCEPTION 'Action % in state % cannot be authorized (must be PROPOSED)', p_action_id, v_action_rec.status
                    USING ERRCODE = 'check_violation';
            END IF;

            IF v_action_rec.expires_at IS NOT NULL AND v_action_rec.expires_at <= clock_timestamp() THEN
                RAISE EXCEPTION 'Action % execution window has expired', p_action_id
                    USING ERRCODE = 'check_violation';
            END IF;

            -- 3. Authoritatively compute canonical operation digest directly from the database action row
            v_canonical := 'action=authorize_action'
                || '|action_id=' || lower(p_action_id::text)
                || '|action_type=' || trim(v_action_rec.action_type)
                || '|request_fingerprint=' || trim(v_action_rec.request_fingerprint)
                || '|target_system=' || trim(v_action_rec.target_system)
                || '|tenant_id=' || lower(p_tenant_id::text);
            v_expected_digest := encode(digest(v_canonical, 'sha256'), 'hex');

            -- If caller provided an operation digest, enforce strict equality with the database-computed digest
            IF p_operation_digest IS NOT NULL AND p_operation_digest != '' AND p_operation_digest != v_expected_digest THEN
                RAISE EXCEPTION 'Operation digest mismatch: caller supplied %, expected %', p_operation_digest, v_expected_digest
                    USING ERRCODE = 'check_violation';
            END IF;

            -- 4. Execute authoritative M1 cryptographic verification
            -- Validates HMAC signature, expiry (<60s), replay, tenant, and caller role
            PERFORM identity.verify_admin_authorization(
                p_auth_token => p_auth_token,
                p_action => 'authorize_action',
                p_operation_digest => v_expected_digest,
                p_target_tenant_id => p_tenant_id
            );

            -- 5. Parse token payload to extract token fields
            v_payload := split_part(p_auth_token, '.', 1);
            v_parts := string_to_array(v_payload, ':');
            IF array_length(v_parts, 1) != 12 THEN
                RAISE EXCEPTION 'Malformed authorization token structure'
                    USING ERRCODE = 'data_exception';
            END IF;

            v_key_id := v_parts[2];
            v_caller_id := NULLIF(v_parts[3], '')::uuid;
            v_token_action := v_parts[7];
            v_target_tenant_id := NULLIF(v_parts[8], '')::uuid;
            v_nonce := v_parts[11];
            v_token_digest := v_parts[12];

            -- Verify extracted token properties against target action and tenant
            IF v_token_action != 'authorize_action' THEN
                RAISE EXCEPTION 'Token action % does not match authorize_action', v_token_action
                    USING ERRCODE = 'check_violation';
            END IF;

            IF v_target_tenant_id != p_tenant_id THEN
                RAISE EXCEPTION 'Token target tenant % does not match action tenant %', v_target_tenant_id, p_tenant_id
                    USING ERRCODE = 'check_violation';
            END IF;

            IF v_token_digest != v_expected_digest THEN
                RAISE EXCEPTION 'Token digest % does not match expected digest %', v_token_digest, v_expected_digest
                    USING ERRCODE = 'check_violation';
            END IF;

            -- 6. Verify consumed nonce record in identity.consumed_assertion_nonces
            SELECT action, caller_id INTO v_consumed_action, v_consumed_caller_id
            FROM identity.consumed_assertion_nonces
            WHERE nonce = v_nonce;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Consumed assertion nonce % was not found in storage', v_nonce
                    USING ERRCODE = 'foreign_key_violation';
            END IF;

            IF v_consumed_action != 'authorize_action' THEN
                RAISE EXCEPTION 'Consumed nonce action % does not match authorize_action', v_consumed_action
                    USING ERRCODE = 'check_violation';
            END IF;

            IF v_consumed_caller_id != v_caller_id THEN
                RAISE EXCEPTION 'Consumed nonce caller % does not match verified token caller %', v_consumed_caller_id, v_caller_id
                    USING ERRCODE = 'check_violation';
            END IF;

            -- 7. Construct reference and atomically insert authorization evidence
            v_reference := v_key_id || ':' || v_nonce;

            INSERT INTO execution.authorization_evidence (
                reference,
                tenant_id,
                action_id,
                nonce,
                key_id,
                caller_id,
                operation_digest,
                authorized_at
            ) VALUES (
                v_reference,
                p_tenant_id,
                p_action_id,
                v_nonce,
                v_key_id,
                v_caller_id,
                v_expected_digest,
                clock_timestamp()
            );

            RETURN v_reference;
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                ALTER FUNCTION execution.record_authorization_evidence(uuid, uuid, text, text) OWNER TO proofrail_migrator;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT EXECUTE ON FUNCTION execution.record_authorization_evidence(uuid, uuid, text, text) TO proofrail_app;
            END IF;
        END $$;
        """
    )

    # 6. Strengthen execution.protect_action_authorization_ref trigger to fail closed
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.protect_action_authorization_ref()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, identity, public, pg_temp
        AS $$
        BEGIN
            -- 1. Once assigned, authorization_ref is strictly immutable
            IF OLD.authorization_ref IS NOT NULL AND NEW.authorization_ref IS DISTINCT FROM OLD.authorization_ref THEN
                RAISE EXCEPTION 'authorization_ref is immutable once assigned (action: %)', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;

            -- 2. Fail closed: an action can only transition to or become AUTHORIZED if it has a non-null authorization_ref
            IF NEW.status = 'AUTHORIZED' AND NEW.authorization_ref IS NULL THEN
                RAISE EXCEPTION 'Action % cannot transition to AUTHORIZED without valid authorization_ref', NEW.id
                    USING ERRCODE = 'check_violation';
            END IF;

            -- 3. If authorization_ref is being assigned from NULL:
            IF OLD.authorization_ref IS NULL AND NEW.authorization_ref IS NOT NULL THEN
                IF NEW.status != 'AUTHORIZED' THEN
                    RAISE EXCEPTION 'authorization_ref can only be assigned when transitioning to AUTHORIZED (action: %)', OLD.id
                        USING ERRCODE = 'check_violation';
                END IF;

                -- Verify that the authorization reference corresponds to valid authorization evidence
                IF NOT EXISTS (
                    SELECT 1 FROM execution.authorization_evidence
                    WHERE reference = NEW.authorization_ref
                      AND tenant_id = NEW.tenant_id
                      AND action_id = NEW.id
                ) THEN
                    RAISE EXCEPTION 'authorization_ref % does not match valid authorization evidence for action %',
                        NEW.authorization_ref, NEW.id
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                ALTER FUNCTION execution.protect_action_authorization_ref() OWNER TO proofrail_migrator;
            END IF;
        END $$;
        """
    )

    # 7. Update RLS policy to allow administrative retention procedures to inspect evidence across all tenants
    op.execute(
        """
        DROP POLICY IF EXISTS tenant_isolation_auth_evidence ON execution.authorization_evidence;
        CREATE POLICY tenant_isolation_auth_evidence ON execution.authorization_evidence FOR ALL
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
                OR current_user = 'proofrail_migrator'
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
                OR current_user = 'proofrail_migrator'
            );
        """
    )

    # 8. Re-enable and force RLS on authorization_evidence
    op.execute("ALTER TABLE execution.authorization_evidence ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.authorization_evidence FORCE ROW LEVEL SECURITY;")


def downgrade() -> None:
    op.execute("ALTER TABLE execution.authorization_evidence DISABLE ROW LEVEL SECURITY;")

    # Drop trusted functions
    op.execute(
        "DROP FUNCTION IF EXISTS execution.record_authorization_evidence(uuid, uuid, text, text);"
    )
    op.execute("DROP FUNCTION IF EXISTS execution.purge_expired_consumed_nonces(interval);")

    # Revert trigger function
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.protect_action_authorization_ref()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, identity, public, pg_temp
        AS $$
        BEGIN
            IF OLD.authorization_ref IS NOT NULL AND NEW.authorization_ref IS DISTINCT FROM OLD.authorization_ref THEN
                RAISE EXCEPTION 'authorization_ref is immutable once assigned (action: %)', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;

            IF OLD.authorization_ref IS NULL AND NEW.authorization_ref IS NOT NULL THEN
                IF NEW.status != 'AUTHORIZED' THEN
                    RAISE EXCEPTION 'authorization_ref can only be assigned when transitioning to AUTHORIZED (action: %)', OLD.id
                        USING ERRCODE = 'check_violation';
                END IF;

                IF NOT EXISTS (
                    SELECT 1 FROM execution.authorization_evidence
                    WHERE reference = NEW.authorization_ref
                      AND tenant_id = NEW.tenant_id
                      AND action_id = NEW.id
                ) THEN
                    RAISE EXCEPTION 'authorization_ref % does not match valid authorization evidence for action %',
                        NEW.authorization_ref, NEW.id
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    # Maintain fail-closed foreign key (keep ON DELETE RESTRICT)
    op.execute(
        """
        ALTER TABLE execution.authorization_evidence
            DROP CONSTRAINT IF EXISTS fk_auth_evidence_consumed_nonce;
        ALTER TABLE execution.authorization_evidence
            ADD CONSTRAINT fk_auth_evidence_consumed_nonce
            FOREIGN KEY (nonce) REFERENCES identity.consumed_assertion_nonces(nonce)
            ON DELETE RESTRICT;
        """
    )

    # Maintain fail-closed table privileges: proofrail_app retains SELECT only (NEVER restore INSERT)
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT SELECT ON execution.authorization_evidence TO proofrail_app;
                REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON execution.authorization_evidence FROM proofrail_app;
            END IF;
        END $$;
        """
    )

    op.execute("ALTER TABLE execution.authorization_evidence ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.authorization_evidence FORCE ROW LEVEL SECURITY;")
