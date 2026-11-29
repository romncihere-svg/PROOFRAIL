# PROOFRAIL — Database Schema & Data Architecture

## 1. Relational Entity-Relationship Diagram (ERD)

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ TENANTS : contains
    TENANTS ||--o{ ENVIRONMENTS : defines
    TENANTS ||--o{ AGENTS : registers
    TENANTS ||--o{ TENANT_MEMBERSHIPS : binds
    USERS ||--o{ TENANT_MEMBERSHIPS : holds
    TENANTS ||--o{ USER_INVITATIONS : issues
    AGENTS ||--o{ API_KEYS : authenticated_by
    TENANTS ||--o{ POLICIES : configures
    POLICIES ||--o{ POLICY_VERSIONS : revisions
    TENANTS ||--o{ ACTIONS : proposes
    ACTIONS ||--o{ APPROVAL_REQUESTS : requires
    APPROVAL_REQUESTS ||--o{ APPROVAL_VOTES : records
    ACTIONS ||--o{ ACTION_ATTEMPTS : executes
    ACTIONS ||--o{ VERIFICATION_PROBES : verifies
    ACTIONS ||--o{ RECONCILIATION_JOBS : recovers
    ACTIONS ||--o{ QUARANTINED_ENTITIES : isolates
    TENANTS ||--o{ PENDING_EVENTS : stages
    TENANTS ||--o{ EVIDENCE_RECORDS : chains
    TENANTS ||--o{ MERKLE_ANCHORS : seals

    ORGANIZATIONS {
        uuid id PK
        string name
        string slug UK
        string billing_tier
        timestamp created_at
    }

    TENANTS {
        uuid id PK
        uuid organization_id FK
        string name
        string slug
        string status
        jsonb quotas
        timestamp created_at
    }

    ENVIRONMENTS {
        uuid id PK
        uuid tenant_id FK
        string name
        string slug
        boolean is_production
        timestamp created_at
    }

    AGENTS {
        uuid id PK
        uuid tenant_id FK
        string name
        string framework
        string identity_urn UK
        jsonb permissions
        timestamp created_at
    }

    ACTIONS {
        uuid id PK
        uuid tenant_id FK
        uuid environment_id FK
        uuid agent_id FK
        string idempotency_key
        string invocation_id
        uuid operation_id
        string action_type
        string target_system
        string status
        bigint last_fencing_token
        string payload_hash
        jsonb sanitized_payload
        string wire_payload_digest
        string ephemeral_vault_uri
        jsonb expected_outcome
        float risk_score
        string correlation_id
        uuid temporal_workflow_id UK
        timestamp created_at
        timestamp completed_at
    }

    ACTION_ATTEMPTS {
        uuid id PK
        uuid action_id FK
        integer attempt_number
        bigint fencing_token
        string status
        integer http_status_code
        jsonb sanitized_request_headers
        jsonb sanitized_request
        jsonb sanitized_response_headers
        jsonb sanitized_response
        string wire_payload_digest
        string ephemeral_vault_uri
        integer latency_ms
        string error_message
        timestamp started_at
        timestamp completed_at
    }

    ACTION_DISPATCH_GATES {
        uuid action_id PK,FK
        uuid tenant_id FK
        string gate_state
        bigint active_fencing_token
        uuid active_journal_id
        string active_proxy_id
        timestamp gate_acquired_at
        timestamp heartbeat_expires_at
        timestamp updated_at
    }

    EGRESS_JOURNAL {
        uuid id PK
        uuid action_id FK
        uuid tenant_id FK
        bigint fencing_token
        uuid operation_id
        string target_endpoint
        string payload_digest
        string status
        string proxy_id
        timestamp dispatched_at
        timestamp completed_at
    }

    QUARANTINED_ENTITIES {
        uuid id PK
        uuid tenant_id FK
        uuid action_id FK
        string entity_urn
        string quarantine_reason
        string status
        uuid resolved_by FK
        string resolution_action
        string resolution_audit_note
        timestamp quarantined_at
        timestamp resolved_at
    }

    PENDING_EVENTS {
        uuid id PK
        uuid tenant_id FK
        uuid action_id FK
        string event_type
        string payload_hash
        string platform_signature
        timestamp created_at
    }

    EVIDENCE_RECORDS {
        uuid id PK
        uuid tenant_id FK
        uuid action_id FK
        string event_type
        bigint sequence_number
        string prev_block_hash
        string payload_hash
        string block_hash UK
        string platform_signature
        timestamp created_at
    }

    MERKLE_ANCHORS {
        uuid id PK
        uuid tenant_id FK
        string merkle_root UK
        string key_version
        bigint start_sequence
        bigint end_sequence
        integer total_events
        string signed_manifest_uri
        string signature
        timestamp anchored_at
    }
```

---

## 2. PostgreSQL DDL Specification

```sql
-- Ensure PostgreSQL 16+ features and extensions are enabled
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================================
-- SCHEMA: identity
-- ============================================================================
CREATE SCHEMA IF NOT EXISTS identity;

CREATE TABLE identity.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(64) NOT NULL UNIQUE,
    billing_tier VARCHAR(32) NOT NULL DEFAULT 'standard',
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE identity.tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES identity.organizations(id) ON DELETE RESTRICT,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active',
    quotas JSONB NOT NULL DEFAULT '{"max_actions_per_month": 100000, "max_concurrent_workflows": 50}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_org_tenant_slug UNIQUE (organization_id, slug)
);

CREATE TABLE identity.environments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    name VARCHAR(64) NOT NULL,
    slug VARCHAR(64) NOT NULL,
    is_production BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_tenant_env_slug UNIQUE (tenant_id, slug)
);

CREATE TABLE identity.agents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    framework VARCHAR(64) NOT NULL DEFAULT 'custom',
    identity_urn VARCHAR(255) NOT NULL UNIQUE,
    permissions JSONB NOT NULL DEFAULT '[]',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE identity.users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    role VARCHAR(64) NOT NULL DEFAULT 'operator', -- admin, security_lead, operator, auditor
    password_hash VARCHAR(255),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_tenant_user_email UNIQUE (tenant_id, email)
);

CREATE TABLE identity.tenant_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    role VARCHAR(64) NOT NULL DEFAULT 'operator',
    status VARCHAR(32) NOT NULL DEFAULT 'active', -- active, suspended, revoked
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_user_tenant_membership UNIQUE (user_id, tenant_id)
);

CREATE TABLE identity.user_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    role VARCHAR(64) NOT NULL DEFAULT 'operator',
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    invited_by_user_id UUID REFERENCES identity.users(id) ON DELETE SET NULL,
    claimed_by_user_id UUID REFERENCES identity.users(id) ON DELETE SET NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'pending', -- pending, accepted, expired, revoked
    expires_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE identity.api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    agent_id UUID REFERENCES identity.agents(id) ON DELETE SET NULL,
    key_prefix VARCHAR(16) NOT NULL,
    key_hash VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    scopes JSONB NOT NULL DEFAULT '["actions:propose", "actions:read"]',
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- ============================================================================
-- SCHEMA: policy
-- ============================================================================
CREATE SCHEMA IF NOT EXISTS policy;

CREATE TABLE policy.policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    target_system VARCHAR(128) NOT NULL,
    action_type VARCHAR(128) NOT NULL,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE policy.policy_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id UUID NOT NULL REFERENCES policy.policies(id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    cel_expression TEXT NOT NULL,
    effect VARCHAR(32) NOT NULL, -- ALLOW, REQUIRE_APPROVAL, DENY
    approval_config JSONB NOT NULL DEFAULT '{}',
    risk_weight FLOAT NOT NULL DEFAULT 0.5,
    created_by UUID REFERENCES identity.users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_policy_version UNIQUE (policy_id, version_number)
);

-- ============================================================================
-- SCHEMA: execution
-- ============================================================================
CREATE SCHEMA IF NOT EXISTS execution;

-- Authoritative Single Production Fencing Token Counter (Transactionally Updated Row)
CREATE TABLE execution.fencing_coordination (
    counter_name VARCHAR(64) PRIMARY KEY,
    current_token BIGINT NOT NULL DEFAULT 0,
    last_reseeded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO execution.fencing_coordination (counter_name, current_token) 
VALUES ('global_action_fencing', 0) ON CONFLICT DO NOTHING;

CREATE TABLE execution.actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE RESTRICT,
    environment_id UUID NOT NULL REFERENCES identity.environments(id) ON DELETE RESTRICT,
    agent_id UUID NOT NULL REFERENCES identity.agents(id) ON DELETE RESTRICT,
    idempotency_key VARCHAR(128) NOT NULL,
    invocation_id VARCHAR(128) NOT NULL,
    operation_id UUID NOT NULL, -- UUIDv7 generated authoritatively by API Gateway Ingress Handler
    action_type VARCHAR(128) NOT NULL,
    target_system VARCHAR(128) NOT NULL,
    status VARCHAR(64) NOT NULL DEFAULT 'PROPOSED', 
    -- Status Enum: 
    --   Transient:   PROPOSED, PENDING_APPROVAL, APPROVED, REJECTED, EXECUTING, 
    --                MUTATION_APPLIED, INDETERMINATE, VERIFYING, RECOVERING
    --   Suspended:   MANUAL_INTERVENTION_REQUIRED (Quarantined, Non-Terminal)
    --   Terminal:    VERIFIED_SUCCESS, VERIFICATION_FAILED, VERIFICATION_TIMED_OUT, 
    --                RECONCILED, BLOCKED, APPROVAL_TIMED_OUT
    last_fencing_token BIGINT NOT NULL DEFAULT 0,
    payload_hash VARCHAR(64) NOT NULL,        -- RFC 8785 Canonical JSON SHA-256 for mismatch detection
    sanitized_payload JSONB NOT NULL,
    wire_payload_digest VARCHAR(64) NOT NULL, -- Keyed BLAKE3-MAC of raw canonical payload with KMS secret
    ephemeral_vault_uri VARCHAR(1024),        -- S3 URI for KMS-encrypted 14-day ephemeral capture
    expected_outcome JSONB NOT NULL,
    risk_score FLOAT NOT NULL DEFAULT 0.0,
    correlation_id VARCHAR(255) NOT NULL,
    temporal_workflow_id VARCHAR(255) UNIQUE,
    error_summary TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT uq_actions_tenant_operation UNIQUE (tenant_id, operation_id),
    CONSTRAINT uq_actions_tenant_invocation UNIQUE (tenant_id, invocation_id),
    CONSTRAINT uq_tenant_idempotency UNIQUE (tenant_id, idempotency_key)
);

-- Action Attempts: Reconciled to EXCLUDE permanent raw payloads
CREATE TABLE execution.action_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id UUID NOT NULL REFERENCES execution.actions(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL,
    fencing_token BIGINT NOT NULL,
    status VARCHAR(32) NOT NULL, -- SUCCESS, TRANSIENT_FAILURE, PERMANENT_FAILURE, INDETERMINATE
    http_status_code INTEGER,
    sanitized_request_headers JSONB,
    sanitized_request JSONB,
    sanitized_response_headers JSONB,
    sanitized_response JSONB,
    wire_payload_digest VARCHAR(64) NOT NULL,
    ephemeral_vault_uri VARCHAR(1024),
    latency_ms INTEGER NOT NULL,
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_action_attempt UNIQUE (action_id, attempt_number)
);

-- Durable Per-Action Dispatch Gates (Coordinates Dispatch Authorization with Fence Advancement)
CREATE TABLE execution.action_dispatch_gates (
    action_id UUID PRIMARY KEY REFERENCES execution.actions(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE RESTRICT,
    gate_state VARCHAR(32) NOT NULL DEFAULT 'IDLE',
    -- Gate State Enum: IDLE, ADMITTED, AUTHORIZED, CONNECTING, TRANSMISSION_AUTHORIZED, TRANSMITTED_AMBIGUOUS, COMPLETED, CANCELLED
    active_fencing_token BIGINT NOT NULL DEFAULT 0,
    active_journal_id UUID,
    active_proxy_id VARCHAR(64),
    gate_acquired_at TIMESTAMPTZ,
    heartbeat_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Durable Egress Journal (Tracks Every Outbound Wire Transmission Across Lifecycle States)
CREATE TABLE execution.egress_journal (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id UUID NOT NULL REFERENCES execution.actions(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE RESTRICT,
    fencing_token BIGINT NOT NULL,
    operation_id UUID NOT NULL,
    target_endpoint VARCHAR(512) NOT NULL,
    payload_digest VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'ADMITTED',
    -- Status Enum: ADMITTED, AUTHORIZED, CONNECTING, TRANSMISSION_AUTHORIZED, TRANSMITTED_AMBIGUOUS, COMPLETED, CANCELLED
    proxy_id VARCHAR(64) NOT NULL,
    dispatched_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    error_summary TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- ============================================================================
-- SCHEMA: approval
-- ============================================================================
CREATE SCHEMA IF NOT EXISTS approval;

CREATE TABLE approval.approval_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    action_id UUID NOT NULL REFERENCES execution.actions(id) ON DELETE CASCADE,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    required_approvals INTEGER NOT NULL DEFAULT 1,
    approver_roles JSONB NOT NULL DEFAULT '["admin", "security_lead"]',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    resolved_at TIMESTAMPTZ
);

CREATE TABLE approval.approval_votes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    approval_request_id UUID NOT NULL REFERENCES approval.approval_requests(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES identity.users(id) ON DELETE RESTRICT,
    decision VARCHAR(32) NOT NULL, -- APPROVE, REJECT
    rationale TEXT,
    signature VARCHAR(512),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_approval_user_vote UNIQUE (approval_request_id, user_id)
);

-- ============================================================================
-- SCHEMA: verification
-- ============================================================================
CREATE SCHEMA IF NOT EXISTS verification;

CREATE TABLE verification.verification_probes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id UUID NOT NULL REFERENCES execution.actions(id) ON DELETE CASCADE,
    probe_number INTEGER NOT NULL,
    verification_mode VARCHAR(32) NOT NULL, -- DIRECT_QUERY, POLLING, WEBHOOK_ATTESTATION, UNVERIFIABLE_ATTESTATION
    status VARCHAR(32) NOT NULL,            -- PENDING, MATCHED, MISMATCH, TIMEOUT, ERROR
    probe_query JSONB NOT NULL,
    observed_state JSONB,
    assertion_passed BOOLEAN NOT NULL DEFAULT FALSE,
    failure_reason TEXT,
    probed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    latency_ms INTEGER NOT NULL,
    CONSTRAINT uq_action_probe UNIQUE (action_id, probe_number)
);

-- ============================================================================
-- SCHEMA: recovery
-- ============================================================================
CREATE SCHEMA IF NOT EXISTS recovery;

CREATE TABLE recovery.reconciliation_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id UUID NOT NULL REFERENCES execution.actions(id) ON DELETE CASCADE,
    trigger_reason VARCHAR(64) NOT NULL,
    compensation_classification VARCHAR(32) NOT NULL DEFAULT 'QUARANTINE_AND_ISOLATE',
    -- SAFE_CLEANUP, GATED_COMPENSATION, QUARANTINE_AND_ISOLATE
    status VARCHAR(32) NOT NULL DEFAULT 'IN_PROGRESS',
    compensation_strategy VARCHAR(64) NOT NULL,
    compensation_payload JSONB NOT NULL,
    execution_result JSONB,
    started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ
);

-- Quarantined Entities: Managed Human Exit Protocol (Suspended / Non-Terminal)
CREATE TABLE recovery.quarantined_entities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE CASCADE,
    action_id UUID NOT NULL REFERENCES execution.actions(id) ON DELETE CASCADE,
    entity_urn VARCHAR(255) NOT NULL,
    quarantine_reason VARCHAR(64) NOT NULL, -- VERIFICATION_TIMED_OUT, VERIFICATION_FAILED_DESTRUCTIVE, COMPENSATION_FAILED
    status VARCHAR(32) NOT NULL DEFAULT 'QUARANTINED', -- QUARANTINED, RESOLVED_REVERIFIED, RESOLVED_COMPENSATED, RESOLVED_MANUALLY
    resolved_by UUID REFERENCES identity.users(id),
    resolution_action VARCHAR(64), -- OPERATOR_REVERIFY, OPERATOR_COMPENSATE, OPERATOR_RECONCILE_MANUAL
    resolution_audit_note TEXT,
    quarantined_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    resolved_at TIMESTAMPTZ
);

-- ============================================================================
-- SCHEMA: evidence (Two-Stream Staging & Chained Ledger)
-- ============================================================================
CREATE SCHEMA IF NOT EXISTS evidence;

CREATE TABLE evidence.pending_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    action_id UUID NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    payload_hash VARCHAR(64) NOT NULL,
    platform_signature VARCHAR(512) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE evidence.evidence_records (
    id UUID DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    action_id UUID NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    sequence_number BIGINT NOT NULL,
    prev_block_hash VARCHAR(64) NOT NULL,
    payload_hash VARCHAR(64) NOT NULL,
    block_hash VARCHAR(64) NOT NULL,
    platform_signature VARCHAR(512) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, created_at, id)
) PARTITION BY RANGE (created_at);

CREATE TABLE evidence.evidence_records_2026_11 PARTITION OF evidence.evidence_records
    FOR VALUES FROM ('2026-11-01 00:00:00+00') TO ('2026-12-01 00:00:00+00');
CREATE TABLE evidence.evidence_records_2026_12 PARTITION OF evidence.evidence_records
    FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');

CREATE TABLE evidence.merkle_anchors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    merkle_root VARCHAR(64) NOT NULL UNIQUE,
    key_version VARCHAR(32) NOT NULL DEFAULT 'v1',
    start_sequence BIGINT NOT NULL,
    end_sequence BIGINT NOT NULL,
    total_events INTEGER NOT NULL,
    signed_manifest_uri VARCHAR(1024) NOT NULL,
    signature VARCHAR(512) NOT NULL,
    anchored_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Per-Record Crypto-Shredding Key Registry (Two-Stage Erasure Lifecycle)
-- NOTE: Raw or wrapped key bytes are NEVER stored in PostgreSQL to eliminate leakage
-- across MVCC heap dead tuples, WAL archives, streaming replicas, EBS snapshots, and backups.
-- HashiCorp Vault Transit Engine configuration requirement:
-- Keys must be configured with `deletion_allowed: true`.
-- Two-Stage Erasure Semantics:
-- 1. ACTIVE_SYSTEM_ERASURE_COMPLETE: Immediately after active Vault key deletion and S3 object deletion.
--    Vault GET -> 404, decrypt -> 404/400, S3 HeadObject -> 404.
-- 2. PERMANENT_CRYPTOGRAPHIC_DESTRUCTION: Achieved after the 14-day rolling retention window expires,
--    when all pre-deletion Vault Raft snapshots, WAL archives, and EBS snapshots are expunged from cold storage.
-- S3 Storage Invariants: Ephemeral captures bucket must NOT have long-term Object Lock Compliance Mode
-- that prevents 14-day deletion. If S3 versioning is enabled, deletion workers must issue DeleteObject with
-- explicit VersionId or configure S3 Lifecycle NoncurrentVersionExpiration = 14 days.
CREATE TABLE evidence.ephemeral_vault_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES identity.tenants(id) ON DELETE RESTRICT,
    action_id UUID NOT NULL REFERENCES execution.actions(id) ON DELETE RESTRICT,
    attempt_number INT NOT NULL DEFAULT 1,
    kms_key_path VARCHAR(512) NOT NULL, -- Isolated destroyable key in Vault/CloudHSM (e.g., 'transit/keys/rec-{tenant_id}-{action_id}')
    s3_uri VARCHAR(1024) NOT NULL,      -- S3 ciphertext object location
    iv BYTEA NOT NULL,                  -- 12-byte GCM initialization vector
    auth_tag BYTEA NOT NULL,            -- 16-byte GCM authentication tag
    erasure_stage VARCHAR(64) NOT NULL DEFAULT 'ACTIVE', 
    -- Enum: ACTIVE, ACTIVE_SYSTEM_ERASURE_COMPLETE, PERMANENT_CRYPTOGRAPHIC_DESTRUCTION
    is_shredded BOOLEAN NOT NULL DEFAULT FALSE,
    active_erasure_at TIMESTAMPTZ,
    backup_retention_expires_at TIMESTAMPTZ NOT NULL, -- Timestamp when 14-day rolling DR backups expire
    permanent_destruction_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,                  -- Operational expiration deadline
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_ephemeral_vault_record UNIQUE (tenant_id, action_id, attempt_number)
);
```

---

## 3. Database Triggers for Application-Level SQL Protection

```sql
CREATE OR REPLACE FUNCTION evidence.prevent_evidence_tampering()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'SECURITY VIOLATION: Updates and deletes are prohibited on evidence.evidence_records. Row ID: %', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_immutable_evidence_records
BEFORE UPDATE OR DELETE ON evidence.evidence_records
FOR EACH ROW EXECUTE FUNCTION evidence.prevent_evidence_tampering();
```
*Note on Security Boundary:* Database triggers protect against application-level SQL injection and unprivileged connection accounts. They do not prevent database superusers from altering state. Non-repudiation against privileged database administrators is guaranteed via external hourly exports to Amazon S3 Object Lock in Compliance Mode.

---

## 4. Authoritative Fencing Generation & Explicit Fencing-Row Locking Protocol

### 4.1 Two-Tier Fencing Token Coordination Architecture
Ordinary conditional updates on the action row (`WHERE last_fencing_token < :fencing_token`) or `UPDATE ... FROM other_table` clauses do **not** acquire row-level locks on the coordination table in PostgreSQL. Under `READ COMMITTED`, an un-locked query only evaluates against an MVCC snapshot, allowing race conditions between concurrent workers.

PROOFRAIL implements an **explicit fencing-row locking protocol** in PostgreSQL using two coordination tiers:
1. **Global Monotonic Generator (`global_action_fencing`):** Monotonically allocates cluster-wide tokens across normal operations and failover re-seeding events.
2. **Authoritative Active Fence (`action:{action_id}`):** Represents the single authoritative fencing row for each action scope, locked explicitly by all competing transactions.

### 4.2 Token Acquisition, Dispatch Gate Coordination & Lock Registration (TX 1)
Prior to attempting any external dispatch, the worker acquires a global token and coordinates with the durable per-action dispatch gate (`execution.action_dispatch_gates`) under an **exclusive row lock (`FOR UPDATE`)**:

```sql
-- ============================================================================
-- TRANSACTION 1: Token Acquisition & Durable Dispatch Gate Coordination
-- ============================================================================
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- 1. Advance cluster-wide monotonic counter
UPDATE execution.fencing_coordination
SET current_token = current_token + 1,
    updated_at = clock_timestamp()
WHERE counter_name = 'global_action_fencing'
RETURNING current_token; -- Yields :fencing_token (e.g. 10 or 11)

-- 2. Inspect and coordinate with the durable per-action dispatch gate
SELECT gate_state, active_fencing_token, active_journal_id, heartbeat_expires_at
FROM execution.action_dispatch_gates
WHERE action_id = :action_id
FOR UPDATE;

-- EVALUATION OF GATE STATE:
-- Case A: gate_state IN ('IDLE', 'CLOSED', 'COMPLETED', 'CANCELLED')
--   Gate is idle; safe to advance fence.
--   Advance active fence to :fencing_token.
-- Case B: gate_state = 'ADMITTED'
--   Request admitted but not yet authorized. Cancel queued journal entry:
--   UPDATE execution.egress_journal SET status = 'CANCELLED' WHERE id = :active_journal_id;
-- Case C: gate_state IN ('AUTHORIZED', 'CONNECTING') and transmission has NOT been authorized/started
--   Safely revoke authorization before socket writes occur:
--   UPDATE execution.egress_journal SET status = 'CANCELLED' WHERE id = :active_journal_id;
--   UPDATE execution.action_dispatch_gates SET gate_state = 'CANCELLED' WHERE action_id = :action_id;
-- Case D: gate_state IN ('TRANSMISSION_AUTHORIZED', 'TRANSMITTED_AMBIGUOUS')
--   Transmission already authorized or outcome ambiguous! Cannot recall on-wire bytes!
--   ROLLBACK;
--   RAISE ActiveTransmissionInProgressError('Cannot advance fence while transmission is authorized or ambiguous');

-- 3. Upsert authoritative action fence and update dispatch gate
INSERT INTO execution.fencing_coordination (counter_name, current_token, updated_at)
VALUES ('action:' || :action_id, :fencing_token, clock_timestamp())
ON CONFLICT (counter_name) DO UPDATE
SET current_token = EXCLUDED.current_token,
    updated_at = clock_timestamp()
WHERE execution.fencing_coordination.current_token < EXCLUDED.current_token;

INSERT INTO execution.action_dispatch_gates (action_id, tenant_id, gate_state, active_fencing_token, updated_at)
VALUES (:action_id, :tenant_id, 'IDLE', :fencing_token, clock_timestamp())
ON CONFLICT (action_id) DO UPDATE
SET active_fencing_token = EXCLUDED.active_fencing_token,
    gate_state = 'IDLE',
    updated_at = clock_timestamp();

COMMIT;
```

### 4.3 The Durable Egress Dispatch Protocol & Standardized Transmission Sequence

All outbound mutations across all target classes pass through `proofrail-egress-proxy`. The protocol standardizes on one exact sequence:
1. **Acquire durable gate (`TX_AUTHORIZE_GATE`):** Sets `gate_state = 'AUTHORIZED'`, 10s heartbeat lease (`heartbeat_expires_at`).
2. **Establish TCP/TLS connection (`CONNECTING`):** Resolves DNS, completes 3-way handshake and TLS negotiation. Sockets are connected; **zero HTTP payload bytes sent**.
3. **Revalidate gate and commit `TX_START_TRANSMISSION` (`TRANSMISSION_AUTHORIZED`):** Verifies gate under lock; commits authorization. This is **Event 1 (Durable Transmission Authorization Commit)**.
4. **Begin writing request bytes:** Flushes HTTP headers and body to local OS socket buffer (`send()` / `write()`). This is **Event 2 (Local Socket Write)**.
5. **Persist response or mark outcome ambiguous (`TX_RELEASE_GATE`):** This records **Event 3 (Remote Receipt / Execution)** or quarantines on failure.

> [!IMPORTANT]
> **Linearization Point & Non-Atomicity Definition:**
> Database commit and physical socket writes are separate, non-atomic events. `TX_START_TRANSMISSION` commits durable transmission authorization in PostgreSQL WAL, serializing authorization with fence advancement. Local socket write occurs after commit. Neither PostgreSQL nor local OS sockets participate in an atomic distributed transaction with external HTTP servers.

#### 1. Dispatch Admission & Gate Acquisition (`TX_AUTHORIZE_GATE`)
```sql
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- 1. Lock the dispatch gate for this action
SELECT gate_state, active_fencing_token
FROM execution.action_dispatch_gates
WHERE action_id = :action_id
FOR UPDATE;

-- 2. Strict Token Equality Validation
-- IF active_fencing_token != :ticket_fencing_token OR gate_state NOT IN ('IDLE', 'CANCELLED', 'ADMITTED') THEN
--     ROLLBACK;
--     RAISE DispatchGateAdmissionRejectedError('Token mismatch or gate already held');
-- END IF;

-- 3. Acquire gate and record authorization in journal
UPDATE execution.action_dispatch_gates
SET gate_state = 'AUTHORIZED',
    active_proxy_id = :proxy_id,
    active_journal_id = :journal_id,
    gate_acquired_at = clock_timestamp(),
    heartbeat_expires_at = clock_timestamp() + INTERVAL '10 seconds',
    updated_at = clock_timestamp()
WHERE action_id = :action_id;

INSERT INTO execution.egress_journal (
    id, action_id, tenant_id, fencing_token, operation_id, target_endpoint, payload_digest, status, proxy_id, created_at
) VALUES (
    :journal_id, :action_id, :tenant_id, :ticket_fencing_token, :operation_id, :target_endpoint, :payload_digest, 'AUTHORIZED', :proxy_id, clock_timestamp()
);

COMMIT; -- *** DISPATCH GATE ACQUIRED & AUTHORIZATION RECORDED ***
```

-- Step 2: Establish TCP/TLS handshake without sending HTTP payload (CONNECTING).

#### 2. Pre-Socket Transmission Authorization (`TX_START_TRANSMISSION`)
Strictly before writing the first request byte to the external TCP socket:
```sql
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- 1. Validate gate ownership under lock
SELECT gate_state, active_fencing_token
FROM execution.action_dispatch_gates
WHERE action_id = :action_id
FOR UPDATE;

-- IF gate_state != 'AUTHORIZED' OR active_fencing_token != :ticket_fencing_token THEN
--     ROLLBACK;
--     RAISE DispatchGateRevokedError('Gate revoked by newer fence advancement');
-- END IF;

-- 2. Transition gate and journal to TRANSMISSION_AUTHORIZED
UPDATE execution.action_dispatch_gates
SET gate_state = 'TRANSMISSION_AUTHORIZED',
    updated_at = clock_timestamp()
WHERE action_id = :action_id;

UPDATE execution.egress_journal
SET status = 'TRANSMISSION_AUTHORIZED',
    dispatched_at = clock_timestamp()
WHERE id = :journal_id;

COMMIT; -- *** EVENT 1: DURABLE TRANSMISSION AUTHORIZATION COMMITTED (Blocks fence advancement) ***
```

-- Step 4: First Local Socket Write (Event 2). Proxy flushes HTTP headers and body bytes to local OS socket buffer with dynamic Vault credentials.

#### 3. Post-Dispatch Completion & Gate Release (`TX_RELEASE_GATE`)
When target returns clean response:
```sql
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- 1. Record attempt and transition action
UPDATE execution.actions
SET status = 'MUTATION_APPLIED',
    last_fencing_token = :fencing_token,
    updated_at = clock_timestamp()
WHERE id = :action_id AND status = 'EXECUTING';

INSERT INTO execution.action_attempts (
    id, action_id, attempt_number, fencing_token, status, http_status_code,
    sanitized_request, sanitized_response, wire_payload_digest, latency_ms, completed_at
) VALUES (
    :attempt_id, :action_id, :attempt_number, :fencing_token, 'SUCCESS', :http_status_code,
    :sanitized_request, :sanitized_response, :wire_payload_digest, :latency_ms, clock_timestamp()
);

-- 2. Update journal and release gate
UPDATE execution.egress_journal
SET status = 'COMPLETED', completed_at = clock_timestamp()
WHERE id = :journal_id;

UPDATE execution.action_dispatch_gates
SET gate_state = 'COMPLETED', updated_at = clock_timestamp()
WHERE action_id = :action_id;

COMMIT;
```

> [!CRITICAL]
> **Mandatory Quarantined Gate-Release Evidence Bundle:**
> If a proxy stalls after `TX_START_TRANSMISSION`, heartbeat expiration does **NOT** prove process death. A gate in `TRANSMISSION_AUTHORIZED` or `TRANSMITTED_AMBIGUOUS` must **NEVER** be released back to `IDLE` solely because an out-of-band probe observes an unmutated target. Gate release strictly requires verifying four mandatory conditions:
> 1. **Condition 1 (Positive Execution-Environment Isolation):**
>    - *Hard Termination:* Process PID absent (`kill -0` returns `ESRCH`), container cgroup deleted, Kubelet reports pod `Failed/Terminated`. OR
>    - *Network Isolation:* eBPF endpoint quarantine active, host `FORWARD` drop active for Pod UID & CEP ID, conntrack entries flushed (`conntrack -D`), TCP RST sent, and boundary packet drops verified. OR
>    - *Partitioned Node:* Hardware Node STONITH confirmation receipt.
>    *(If isolation cannot be proven, the gate remains permanently quarantined in `TRANSMITTED_AMBIGUOUS`.)*
> 2. **Condition 2 (Credential Containment - Mandatory Defense-in-Depth):**
>    - Dynamic Vault credential lease or OAuth session associated with `:journal_id` revoked.
>    *(Explicit Boundary: Retained strictly as defense-in-depth; never a substitute for process/network isolation as existing authenticated keep-alive TCP connections or accepted requests cannot be revoked via API keys.)*
> 3. **Condition 3 (Target Ground-Truth Reconciliation):**
>    - Phase 2 out-of-band probe confirms target state is completely unmutated.
> 4. **Condition 4 (Transactional Authorization & Audit):**
>    - Reconciler commits `TX_RELEASE_GATE(status='IDLE')` under `FOR UPDATE` lock, or operator signs `OPERATOR_RECONCILE_MANUAL`.

### 4.3 Explicit Fencing-Row Locking Protocol for Protected Mutations
Every protected mutation—starting with TX 2 (`EXECUTING`) and extending to every subsequent state transition, attempt insertion, and recovery job—must execute the following exact 4-step protocol:

#### Protocol Steps:
1. **Step 1 (Explicit Row Lock Acquisition):**
   Execute `SELECT current_token FROM execution.fencing_coordination WHERE counter_name = 'action:' || :action_id FOR SHARE;`
   In PostgreSQL, `FOR SHARE` locks this specific row against concurrent `FOR UPDATE` modifications. If TX 1 is registering a newer token, `FOR SHARE` blocks until TX 1 commits.
2. **Step 2 (Token Validation):**
   Compare the database `current_token` with the worker's held `:fencing_token`.
   If `current_token != :fencing_token` (e.g., worker holds 10, database holds 11):
   **IMMEDIATELY ROLLBACK;** and raise `StaleFencingTokenError(held=10, current=11)`.
3. **Step 3 (Protected Update):**
   If `current_token == :fencing_token`, execute the state mutation updating `execution.actions` or inserting child rows.
4. **Step 4 (Row-Count Validation & Commit):**
   Assert `ROWCOUNT == 1`. If `ROWCOUNT == 0`, `ROLLBACK;` and raise `ConcurrentStateMutationError`. If `ROWCOUNT == 1`, `COMMIT;`.
   The `FOR SHARE` lock remains continuously held from Step 1 until `COMMIT` or `ROLLBACK`.

---

### 4.4 Concrete Executable SQL Examples

#### 1. Pre-Dispatch Action Transition to EXECUTING (TX 2) & TX1-to-TX2 Race Prevention
If Worker A acquires token 10 in TX 1, but Worker B acquires token 11 in TX 1 *before* Worker A executes TX 2:
```sql
-- ============================================================================
-- TRANSACTION 2: Pre-Dispatch Commitment (EXECUTING)
-- ============================================================================
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- Step 1: Explicitly lock the authoritative fence row in SHARE mode
SELECT current_token 
FROM execution.fencing_coordination 
WHERE counter_name = 'action:' || :action_id 
FOR SHARE;
-- Result: Fetches :db_current_token

-- Step 2: Validate token in application code (or PL/pgSQL block)
-- IF :db_current_token != :fencing_token THEN
--     ROLLBACK;
--     RAISE StaleFencingTokenError;
-- END IF;
-- SCENARIO: If Worker B registered 11, Worker A (holding 10) sees db_current_token = 11.
-- Worker A aborts immediately and NEVER dispatches the external mutation!

-- Step 3: Protected state update
UPDATE execution.actions
SET status = 'EXECUTING',
    last_fencing_token = :fencing_token,
    updated_at = clock_timestamp()
WHERE id = :action_id
  AND last_fencing_token < :fencing_token
  AND status = 'PROPOSED';

-- Step 4: Validate row count
-- IF ROWCOUNT != 1 THEN ROLLBACK; RAISE ConcurrentStateMutationError; END IF;

COMMIT;
```

#### 2. Post-Dispatch Mutation Delivery Commitment (TX 3)
```sql
-- ============================================================================
-- TRANSACTION 3: Commit External Mutation Applied & Log Attempt
-- ============================================================================
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- Step 1: Explicitly acquire FOR SHARE lock
SELECT current_token 
FROM execution.fencing_coordination 
WHERE counter_name = 'action:' || :action_id 
FOR SHARE;

-- Step 2: Application Token Check
-- IF current_token != :fencing_token THEN ROLLBACK; RAISE StaleFencingTokenError; END IF;

-- Step 3: Protected Action State Transition
UPDATE execution.actions
SET status = 'MUTATION_APPLIED',
    last_fencing_token = :fencing_token,
    updated_at = clock_timestamp()
WHERE id = :action_id
  AND last_fencing_token <= :fencing_token
  AND status = 'EXECUTING';

-- Step 4: Record Attempt Logging (Guarded by the same transaction)
INSERT INTO execution.action_attempts (
    id, action_id, attempt_number, fencing_token, status,
    http_status_code, sanitized_request, sanitized_response,
    wire_payload_digest, latency_ms, started_at, completed_at
)
VALUES (
    :attempt_id, :action_id, :attempt_number, :fencing_token, 'SUCCESS',
    :http_status_code, :sanitized_request, :sanitized_response,
    :wire_payload_digest, :latency_ms, :started_at, clock_timestamp()
);

COMMIT;
```

#### 3. Ambiguous Socket Disconnect (TX 3b - INDETERMINATE)
```sql
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

SELECT current_token 
FROM execution.fencing_coordination 
WHERE counter_name = 'action:' || :action_id 
FOR SHARE;
-- IF current_token != :fencing_token THEN ROLLBACK; RAISE StaleFencingTokenError; END IF;

UPDATE execution.actions
SET status = 'INDETERMINATE',
    last_fencing_token = :fencing_token,
    updated_at = clock_timestamp()
WHERE id = :action_id
  AND last_fencing_token <= :fencing_token
  AND status = 'EXECUTING';

COMMIT;
```

#### 4. Verification Transitions (TX 4 & TX 5)
```sql
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

SELECT current_token 
FROM execution.fencing_coordination 
WHERE counter_name = 'action:' || :action_id 
FOR SHARE;
-- IF current_token != :fencing_token THEN ROLLBACK; RAISE StaleFencingTokenError; END IF;

UPDATE execution.actions
SET status = :terminal_status, -- VERIFIED_SUCCESS, VERIFICATION_FAILED, or MANUAL_INTERVENTION_REQUIRED
    last_fencing_token = :fencing_token,
    completed_at = clock_timestamp(),
    updated_at = clock_timestamp()
WHERE id = :action_id
  AND last_fencing_token <= :fencing_token
  AND status = 'VERIFYING';

COMMIT;
```

#### 5. Recovery & Reconciliation Jobs (`recovery.reconciliation_jobs`)
```sql
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

SELECT current_token 
FROM execution.fencing_coordination 
WHERE counter_name = 'action:' || :action_id 
FOR SHARE;
-- IF current_token != :fencing_token THEN ROLLBACK; RAISE StaleFencingTokenError; END IF;

INSERT INTO recovery.reconciliation_jobs (
    id, action_id, trigger_reason, compensation_classification,
    status, compensation_strategy, compensation_payload, started_at
)
VALUES (
    :job_id, :action_id, :trigger_reason, :compensation_classification,
    'IN_PROGRESS', :compensation_strategy, :compensation_payload, clock_timestamp()
);

COMMIT;
```

#### 6. Quarantine Entity Resolution by Human Operator
```sql
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

SELECT current_token 
FROM execution.fencing_coordination 
WHERE counter_name = 'action:' || :action_id 
FOR SHARE;
-- IF current_token != :fencing_token THEN ROLLBACK; RAISE StaleFencingTokenError; END IF;

UPDATE recovery.quarantined_entities
SET status = :resolved_status,
    resolved_by = :operator_user_id,
    resolution_action = :operator_action,
    resolution_audit_note = :audit_note,
    resolved_at = clock_timestamp()
WHERE action_id = :action_id
  AND status = 'QUARANTINED';

COMMIT;
```

---

### 4.5 Concurrency Invariants, Lock Ordering & Retry Behavior
- **Transaction Isolation:** `READ COMMITTED`. Under PostgreSQL `READ COMMITTED`, every `SELECT ... FOR SHARE` statement evaluates the latest committed state. If Worker B commits a newer token in TX 1 while Worker A is waiting, Worker A's statement unblocks and immediately sees Worker B's committed token.
- **Canonical Lock Ordering Rule:**
  To guarantee absence of cyclical wait graphs (deadlocks), all transactions must acquire row locks in strict hierarchy:
  1. `execution.fencing_coordination` (`FOR SHARE` for mutations; `FOR UPDATE` for token registration).
  2. `execution.actions` (`FOR UPDATE`).
  3. Child tables: `execution.action_attempts`, `recovery.reconciliation_jobs`, `recovery.quarantined_entities`.
- **Serialization Failures & Deadlock Retry Policy:**
  If PostgreSQL encounters a transient lock timeout (`55P03 lock_not_available`) or deadlock (`40P01 deadlock_detected`), the worker rolls back and retries using exponential backoff with full jitter:
  $$T_{\text{wait}} = \min(T_{\text{max}}, \, T_{\text{base}} \times 2^{\text{attempt}}) \times \text{Uniform}(0.5, 1.5)$$
  where $T_{\text{base}} = 50\text{ms}$, $T_{\text{max}} = 500\text{ms}$, and maximum retry attempts = 3.

### 4.6 Downstream API Boundary Reality
PROOFRAIL explicitly recognizes that **internal database fencing protects database state only**. 
Advancing the database counter cannot recall or cancel an external HTTP mutation that has already been dispatched across the network to a third-party API that does not support conditional version headers (e.g. Stripe, Salesforce). Downstream duplicate protection relies strictly on:
1. Strict pre-dispatch commitment (TX 1 and TX 2 committing before outbound HTTP transmission).
2. Hard worker isolation (SIGTERM/SIGKILL).
3. Outbound egress credential revocation.
4. Independent verification and reconciliation sweeps before traffic un-freezes.

### 4.4 Operational Security Boundary: Non-Cooperating Downstream APIs
PROOFRAIL explicitly recognizes that **internal database fencing protects database state only**. 
Advancing the database counter cannot recall or cancel an external HTTP mutation that has already been dispatched across the network to a third-party API that does not support conditional version headers (e.g. Stripe, Salesforce). Downstream duplicate protection relies strictly on:
1. Strict pre-dispatch commitment (TX 1 and TX 2 committing before outbound HTTP transmission).
2. Hard worker isolation (SIGTERM/SIGKILL).
3. Outbound egress credential revocation.
4. Independent verification and reconciliation sweeps before traffic un-freezes.

---

## 5. Performance Indexing & Row-Level Security

```sql
CREATE INDEX idx_actions_tenant_status ON execution.actions(tenant_id, status);
CREATE INDEX idx_actions_tenant_created ON execution.actions(tenant_id, created_at DESC);
CREATE INDEX idx_actions_correlation ON execution.actions(tenant_id, correlation_id);
CREATE INDEX idx_actions_operation ON execution.actions(operation_id);
CREATE INDEX idx_attempts_fencing ON execution.action_attempts(fencing_token);

CREATE INDEX idx_pending_events_tenant ON evidence.pending_events(tenant_id, created_at);
CREATE INDEX idx_evidence_tenant_sequence ON evidence.evidence_records(tenant_id, sequence_number);
CREATE INDEX idx_evidence_action ON evidence.evidence_records(action_id);
CREATE INDEX idx_vault_keys_action ON evidence.ephemeral_vault_keys(tenant_id, action_id);

ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval.approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence.evidence_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence.pending_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence.ephemeral_vault_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery.quarantined_entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.user_invitations ENABLE ROW LEVEL SECURITY;

ALTER TABLE identity.api_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.users FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.tenant_memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.user_invitations FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_actions ON execution.actions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_approvals ON approval.approval_requests
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_evidence ON evidence.evidence_records
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_pending ON evidence.pending_events
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_vault_keys ON evidence.ephemeral_vault_keys
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_quarantine ON recovery.quarantined_entities
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_api_keys ON identity.api_keys
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_users ON identity.users
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_tenant_memberships ON identity.tenant_memberships
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
CREATE POLICY tenant_isolation_user_invitations ON identity.user_invitations
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
```

---

## 6. Pre-Authentication Security Definer Lookup Boundary

To eliminate any possibility of caller-settable RLS bypass variables (\pp.is_authenticating\), pre-authentication lookups (which must resolve API keys or human credentials before the tenant context is known) are performed exclusively via dedicated PostgreSQL \SECURITY DEFINER\ stored procedures owned by the unprivileged function-owner role \proofrail_identity_fn_owner\:

\\sql
-- Dedicated unprivileged function owner role (NOLOGIN, NOSUPERUSER, NOBYPASSRLS)
CREATE ROLE proofrail_identity_fn_owner WITH
    NOLOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

-- Dedicated pre-authentication credential verification role (LOGIN, NOSUPERUSER, NOBYPASSRLS)
CREATE ROLE proofrail_auth WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD 'proofrail_auth_dev_pw';

REVOKE proofrail_identity_fn_owner FROM proofrail_app, proofrail_migrator, proofrail_auth;
REVOKE proofrail_auth FROM proofrail_app, proofrail_migrator;
GRANT CONNECT ON DATABASE proofrail TO proofrail_app, proofrail_auth;
GRANT USAGE ON SCHEMA identity TO proofrail_identity_fn_owner, proofrail_auth;

-- Column-level SELECT on identity.users for runtime and auth roles (strictly excludes password_hash)
GRANT SELECT (
    id, tenant_id, email, full_name, role,
    failed_login_attempts, locked_until, is_active,
    last_login_at, created_at, updated_at
) ON identity.users TO proofrail_app, proofrail_auth;
GRANT INSERT, UPDATE, DELETE ON identity.users TO proofrail_app;
GRANT INSERT, UPDATE ON identity.users TO proofrail_auth;

-- Zero default table privileges on schema identity for proofrail_app (ALTER DEFAULT PRIVILEGES revoked)
-- Future tables created in identity schema remain strictly inaccessible to proofrail_app until explicitly migrated.

-- Dedicated tightened RLS policies for proofrail_identity_fn_owner
CREATE POLICY fn_owner_select_tenants ON identity.tenants FOR SELECT TO proofrail_identity_fn_owner USING (status = 'active');
CREATE POLICY fn_owner_select_agents ON identity.agents FOR SELECT TO proofrail_identity_fn_owner USING (is_active = true);
CREATE POLICY fn_owner_select_users ON identity.users FOR SELECT TO proofrail_identity_fn_owner USING (true);
CREATE POLICY fn_owner_update_users ON identity.users FOR UPDATE TO proofrail_identity_fn_owner USING (is_active = true) WITH CHECK (is_active = true);
CREATE POLICY fn_owner_select_api_keys ON identity.api_keys FOR SELECT TO proofrail_identity_fn_owner USING (true);
CREATE POLICY fn_owner_update_api_keys ON identity.api_keys FOR UPDATE TO proofrail_identity_fn_owner USING (revoked_at IS NULL AND is_active = true) WITH CHECK (revoked_at IS NULL AND is_active = true);
CREATE POLICY fn_owner_select_memberships ON identity.tenant_memberships FOR SELECT TO proofrail_identity_fn_owner USING (status = 'active');
CREATE POLICY fn_owner_select_invitations ON identity.user_invitations FOR SELECT TO proofrail_identity_fn_owner USING (is_claimed = false AND is_revoked = false AND expires_at > clock_timestamp());
CREATE POLICY fn_owner_update_invitations ON identity.user_invitations FOR UPDATE TO proofrail_identity_fn_owner USING (is_claimed = false AND is_revoked = false AND expires_at > clock_timestamp()) WITH CHECK (is_claimed = false AND is_revoked = false AND expires_at > clock_timestamp());

-- 1. lookup_api_key_by_prefix (enforces prefix length 8-32, minimal projection)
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
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS \$\$
BEGIN
    IF p_key_prefix IS NULL OR length(p_key_prefix) < 8 OR length(p_key_prefix) > 32 THEN
        RETURN;
    END IF;

    RETURN QUERY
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
END;
\$\$;

-- 2. record_api_key_last_used (updates only active/unrevoked keys)
CREATE OR REPLACE FUNCTION identity.record_api_key_last_used(p_key_id UUID)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS \$\$
BEGIN
    IF p_key_id IS NULL THEN
        RETURN;
    END IF;

    UPDATE identity.api_keys
    SET last_used_at = clock_timestamp()
    WHERE id = p_key_id
      AND is_active = true
      AND revoked_at IS NULL;
END;
\$\$;

-- 3. lookup_user_for_auth (requires mandatory tenant_id to prevent cross-tenant enumeration)
CREATE OR REPLACE FUNCTION identity.lookup_user_for_auth(p_email VARCHAR, p_tenant_id UUID)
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
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS \$\$
BEGIN
    IF p_email IS NULL OR p_tenant_id IS NULL THEN
        RETURN;
    END IF;

    RETURN QUERY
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
    WHERE lower(u.email) = lower(p_email)
      AND u.tenant_id = p_tenant_id
    LIMIT 1;
END;
\$\$;

-- 4. record_user_login_attempt (computes lockout internally, prevents caller tampering)
CREATE OR REPLACE FUNCTION identity.record_user_login_attempt(
    p_user_id UUID,
    p_tenant_id UUID,
    p_success BOOLEAN
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS \$\$
DECLARE
    v_current_failed INT;
BEGIN
    IF p_user_id IS NULL OR p_tenant_id IS NULL THEN
        RETURN;
    END IF;

    IF p_success THEN
        UPDATE identity.users
        SET
            failed_login_attempts = 0,
            locked_until = NULL,
            last_login_at = clock_timestamp(),
            updated_at = clock_timestamp()
        WHERE id = p_user_id AND tenant_id = p_tenant_id;
    ELSE
        SELECT failed_login_attempts INTO v_current_failed
        FROM identity.users
        WHERE id = p_user_id AND tenant_id = p_tenant_id;

        IF FOUND THEN
            v_current_failed := v_current_failed + 1;
            UPDATE identity.users
            SET
                failed_login_attempts = v_current_failed,
                locked_until = CASE
                    WHEN v_current_failed >= 5
                    THEN clock_timestamp() + interval '15 minutes'
                    ELSE locked_until
                END,
                updated_at = clock_timestamp()
            WHERE id = p_user_id AND tenant_id = p_tenant_id;
        END IF;
    END IF;
END;
\$\$;

-- 5. lookup_user_memberships (active memberships in active tenants only)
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
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS \$\$
BEGIN
    IF p_user_id IS NULL THEN
        RETURN;
    END IF;

    RETURN QUERY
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
END;
\$\$;

-- 6. lookup_user_membership (authoritative session revalidation)
CREATE OR REPLACE FUNCTION identity.lookup_user_membership(p_user_id UUID, p_tenant_id UUID)
RETURNS TABLE (
    membership_id UUID,
    tenant_id UUID,
    role VARCHAR,
    status VARCHAR,
    user_is_active BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS \$\$
BEGIN
    IF p_user_id IS NULL OR p_tenant_id IS NULL THEN
        RETURN;
    END IF;

    RETURN QUERY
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
END;
\$\$;

-- 7. lookup_invitation_by_token_hash (validates hash length >= 32, unexpired/unclaimed)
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
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS \$\$
BEGIN
    IF p_token_hash IS NULL OR length(p_token_hash) < 32 THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT
        i.id,
        i.tenant_id,
        i.email,
        i.role,
        i.expires_at,
        i.is_claimed,
        i.is_revoked
    FROM identity.user_invitations i
    WHERE i.invitation_token_hash = p_token_hash
      AND i.is_claimed = false
      AND i.is_revoked = false
      AND i.expires_at > clock_timestamp()
    LIMIT 1;
END;
\$\$;

-- 8. claim_user_invitation (atomic multi-condition claim preventing replay races)
CREATE OR REPLACE FUNCTION identity.claim_user_invitation(
    p_invitation_token_hash VARCHAR,
    p_user_id UUID,
    p_email VARCHAR,
    p_tenant_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS \$\$
DECLARE
    v_updated INT;
BEGIN
    IF p_invitation_token_hash IS NULL OR p_user_id IS NULL OR p_email IS NULL OR p_tenant_id IS NULL THEN
        RETURN FALSE;
    END IF;

    UPDATE identity.user_invitations
    SET
        is_claimed = TRUE,
        claimed_at = clock_timestamp(),
        claimed_by_user_id = p_user_id
    WHERE invitation_token_hash = p_invitation_token_hash
      AND lower(email) = lower(p_email)
      AND tenant_id = p_tenant_id
      AND is_claimed = FALSE
      AND is_revoked = FALSE
      AND expires_at > clock_timestamp();

    GET DIAGNOSTICS v_updated = ROW_COUNT;
    RETURN v_updated > 0;
END;
\$\$;

-- 8b. claim_user_invitation (overloaded: atomic user provisioning, password setting, and membership activation)
CREATE OR REPLACE FUNCTION identity.claim_user_invitation(
    p_invitation_token_hash VARCHAR,
    p_user_id UUID,
    p_email VARCHAR,
    p_tenant_id UUID,
    p_full_name VARCHAR,
    p_password_hash VARCHAR
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
DECLARE
    v_inv_role VARCHAR;
    v_user_exists BOOLEAN;
    v_mem_id UUID;
BEGIN
    IF p_invitation_token_hash IS NULL OR p_user_id IS NULL OR p_email IS NULL OR p_tenant_id IS NULL THEN
        RETURN FALSE;
    END IF;

    SELECT role INTO v_inv_role
    FROM identity.user_invitations
    WHERE invitation_token_hash = p_invitation_token_hash
      AND lower(email) = lower(p_email)
      AND tenant_id = p_tenant_id
      AND is_claimed = FALSE
      AND is_revoked = FALSE
      AND expires_at > clock_timestamp();

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

    -- Provision or link user record FIRST (satisfying foreign key constraint)
    SELECT EXISTS(SELECT 1 FROM identity.users WHERE id = p_user_id) INTO v_user_exists;
    IF NOT v_user_exists THEN
        INSERT INTO identity.users (
            id, tenant_id, email, full_name, role, password_hash, is_active, created_at, updated_at
        ) VALUES (
            p_user_id, p_tenant_id, p_email, p_full_name, v_inv_role, p_password_hash, TRUE, clock_timestamp(), clock_timestamp()
        );
    ELSE
        UPDATE identity.users
        SET full_name = COALESCE(p_full_name, full_name),
            password_hash = COALESCE(p_password_hash, password_hash),
            updated_at = clock_timestamp()
        WHERE id = p_user_id;
    END IF;

    -- Mark invitation claimed
    UPDATE identity.user_invitations
    SET is_claimed = TRUE,
        claimed_at = clock_timestamp(),
        claimed_by_user_id = p_user_id
    WHERE invitation_token_hash = p_invitation_token_hash
      AND lower(email) = lower(p_email)
      AND tenant_id = p_tenant_id
      AND is_claimed = FALSE;

    -- Establish or update tenant membership
    SELECT tm.id INTO v_mem_id
    FROM identity.tenant_memberships tm
    WHERE tm.user_id = p_user_id AND tm.tenant_id = p_tenant_id;

    IF v_mem_id IS NULL THEN
        INSERT INTO identity.tenant_memberships (
            id, user_id, tenant_id, role, status, created_at, updated_at
        ) VALUES (
            gen_random_uuid(), p_user_id, p_tenant_id, v_inv_role, 'active', clock_timestamp(), clock_timestamp()
        );
    ELSE
        UPDATE identity.tenant_memberships tm
        SET role = v_inv_role,
            status = 'active',
            updated_at = clock_timestamp()
        WHERE tm.id = v_mem_id;
    END IF;

    RETURN TRUE;
END;
$$;

-- 9. admin_assign_membership (authorized administrative user provisioning and membership binding)
CREATE OR REPLACE FUNCTION identity.admin_assign_membership(
    p_tenant_id UUID,
    p_email VARCHAR,
    p_full_name VARCHAR,
    p_role VARCHAR,
    p_password_hash VARCHAR DEFAULT NULL,
    p_user_id UUID DEFAULT NULL
)
RETURNS TABLE (user_id UUID, membership_id UUID)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
DECLARE
    v_user_id UUID;
    v_mem_id UUID;
BEGIN
    IF p_tenant_id IS NULL OR p_email IS NULL OR p_role IS NULL THEN
        RAISE EXCEPTION 'tenant_id, email, and role are required';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM identity.tenants WHERE id = p_tenant_id AND status = 'active') THEN
        RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_tenant_id;
    END IF;

    IF p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
        RAISE EXCEPTION 'Invalid role: %', p_role;
    END IF;

    PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

    SELECT id INTO v_user_id FROM identity.users WHERE lower(email) = lower(p_email);
    IF v_user_id IS NULL THEN
        v_user_id := COALESCE(p_user_id, gen_random_uuid());
        INSERT INTO identity.users (
            id, tenant_id, email, full_name, role, password_hash, is_active, created_at, updated_at
        ) VALUES (
            v_user_id, p_tenant_id, p_email, p_full_name, p_role, p_password_hash, TRUE, clock_timestamp(), clock_timestamp()
        );
    ELSE
        UPDATE identity.users
        SET full_name = COALESCE(p_full_name, full_name),
            password_hash = COALESCE(p_password_hash, password_hash),
            updated_at = clock_timestamp()
        WHERE id = v_user_id;
    END IF;

    SELECT tm.id INTO v_mem_id
    FROM identity.tenant_memberships tm
    WHERE tm.user_id = v_user_id AND tm.tenant_id = p_tenant_id;

    IF v_mem_id IS NULL THEN
        v_mem_id := gen_random_uuid();
        INSERT INTO identity.tenant_memberships (
            id, user_id, tenant_id, role, status, created_at, updated_at
        ) VALUES (
            v_mem_id, v_user_id, p_tenant_id, p_role, 'active', clock_timestamp(), clock_timestamp()
        );
    ELSE
        UPDATE identity.tenant_memberships tm
        SET role = p_role,
            status = 'active',
            updated_at = clock_timestamp()
        WHERE tm.id = v_mem_id;
    END IF;

    RETURN QUERY SELECT v_user_id, v_mem_id;
END;
$$;

-- 10. admin_update_membership_status (authorized membership status/role updates)
CREATE OR REPLACE FUNCTION identity.admin_update_membership_status(
    p_tenant_id UUID,
    p_user_id UUID,
    p_role VARCHAR,
    p_status VARCHAR
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
BEGIN
    IF p_tenant_id IS NULL OR p_user_id IS NULL THEN
        RETURN FALSE;
    END IF;

    IF p_role IS NOT NULL AND p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
        RAISE EXCEPTION 'Invalid role: %', p_role;
    END IF;

    IF p_status IS NOT NULL AND p_status NOT IN ('active', 'suspended', 'revoked') THEN
        RAISE EXCEPTION 'Invalid status: %', p_status;
    END IF;

    PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

    UPDATE identity.tenant_memberships
    SET role = COALESCE(p_role, role),
        status = COALESCE(p_status, status),
        updated_at = clock_timestamp()
    WHERE user_id = p_user_id AND tenant_id = p_tenant_id;

    RETURN FOUND;
END;
$$;

-- 11. admin_deactivate_user_account (org-scoped global deactivation)
CREATE OR REPLACE FUNCTION identity.admin_deactivate_user_account(
    p_user_id UUID,
    p_org_id UUID
)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
DECLARE
    v_revoked INT := 0;
BEGIN
    IF p_user_id IS NULL OR p_org_id IS NULL THEN
        RETURN 0;
    END IF;

    UPDATE identity.users
    SET is_active = FALSE,
        updated_at = clock_timestamp()
    WHERE id = p_user_id;

    UPDATE identity.tenant_memberships
    SET status = 'revoked',
        updated_at = clock_timestamp()
    WHERE user_id = p_user_id
      AND tenant_id IN (SELECT id FROM identity.tenants WHERE organization_id = p_org_id);

    GET DIAGNOSTICS v_revoked = ROW_COUNT;
    RETURN v_revoked;
END;
$$;

-- 12. admin_revoke_invitation (authorized invitation cancellation)
CREATE OR REPLACE FUNCTION identity.admin_revoke_invitation(
    p_invitation_id UUID,
    p_tenant_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
DECLARE
    v_updated INT;
BEGIN
    IF p_invitation_id IS NULL OR p_tenant_id IS NULL THEN
        RETURN FALSE;
    END IF;

    PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

    UPDATE identity.user_invitations
    SET is_revoked = TRUE,
        revoked_at = clock_timestamp()
    WHERE id = p_invitation_id
      AND tenant_id = p_tenant_id
      AND is_claimed = FALSE;

    GET DIAGNOSTICS v_updated = ROW_COUNT;
    RETURN v_updated > 0;
END;
$$;

-- 13. admin_revoke_api_key (authorized agent API key rotation and revocation)
CREATE OR REPLACE FUNCTION identity.admin_revoke_api_key(
    p_key_id UUID,
    p_tenant_id UUID,
    p_superseded_by_id UUID DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
DECLARE
    v_updated INT;
BEGIN
    IF p_key_id IS NULL OR p_tenant_id IS NULL THEN
        RETURN FALSE;
    END IF;

    PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

    UPDATE identity.api_keys
    SET is_active = FALSE,
        revoked_at = clock_timestamp(),
        superseded_by_id = p_superseded_by_id
    WHERE id = p_key_id
      AND tenant_id = p_tenant_id;

    GET DIAGNOSTICS v_updated = ROW_COUNT;
    RETURN v_updated > 0;
END;
$$;

-- 14. admin_create_invitation (authorized user invitation provisioning)
CREATE OR REPLACE FUNCTION identity.admin_create_invitation(
    p_tenant_id uuid,
    p_invited_by_user_id uuid,
    p_email character varying,
    p_role character varying,
    p_token_hash character varying,
    p_invitation_id uuid DEFAULT NULL,
    p_expires_at timestamp with time zone DEFAULT NULL
)
RETURNS TABLE (
    id uuid,
    tenant_id uuid,
    email character varying,
    role character varying,
    expires_at timestamp with time zone,
    is_claimed boolean,
    claimed_at timestamp with time zone,
    claimed_by_user_id uuid,
    is_revoked boolean,
    revoked_at timestamp with time zone,
    revoked_by_user_id uuid,
    invited_by_user_id uuid,
    created_at timestamp with time zone
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
DECLARE
    v_id uuid;
    v_expires_at timestamp with time zone;
    v_now timestamp with time zone := clock_timestamp();
BEGIN
    IF p_tenant_id IS NULL OR p_email IS NULL OR p_role IS NULL OR p_token_hash IS NULL THEN
        RAISE EXCEPTION 'tenant_id, email, role, and token_hash are required';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM identity.tenants t WHERE t.id = p_tenant_id AND t.status = 'active') THEN
        RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_tenant_id;
    END IF;

    IF p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
        RAISE EXCEPTION 'Invalid role: %', p_role;
    END IF;

    IF p_invited_by_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM identity.users u WHERE u.id = p_invited_by_user_id) THEN
        RAISE EXCEPTION 'Inviting user % does not exist', p_invited_by_user_id;
    END IF;

    v_id := COALESCE(p_invitation_id, gen_random_uuid());
    v_expires_at := COALESCE(p_expires_at, v_now + interval '7 days');

    PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

    INSERT INTO identity.user_invitations (
        id, tenant_id, email, role, invitation_token_hash, expires_at,
        is_claimed, is_revoked, invited_by_user_id, created_at
    ) VALUES (
        v_id, p_tenant_id, lower(p_email), p_role, p_token_hash, v_expires_at,
        FALSE, FALSE, p_invited_by_user_id, v_now
    );

    RETURN QUERY
    SELECT ui.id, ui.tenant_id, ui.email, ui.role, ui.expires_at,
           ui.is_claimed, ui.claimed_at, ui.claimed_by_user_id,
           ui.is_revoked, ui.revoked_at, ui.revoked_by_user_id,
           ui.invited_by_user_id, ui.created_at
    FROM identity.user_invitations ui
    WHERE ui.id = v_id;
END;
$$;

-- 15. admin_create_agent (authorized agent provisioning)
CREATE OR REPLACE FUNCTION identity.admin_create_agent(
    p_agent_id uuid,
    p_tenant_id uuid,
    p_environment_id uuid,
    p_name character varying,
    p_identity_urn character varying,
    p_framework character varying,
    p_permissions jsonb
)
RETURNS TABLE (
    id uuid,
    tenant_id uuid,
    environment_id uuid,
    name character varying,
    framework character varying,
    identity_urn character varying,
    permissions jsonb,
    is_active boolean,
    created_at timestamp with time zone,
    updated_at timestamp with time zone
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
DECLARE
    v_id uuid;
    v_now timestamp with time zone := clock_timestamp();
    v_perms jsonb;
BEGIN
    IF p_tenant_id IS NULL OR p_name IS NULL OR p_identity_urn IS NULL THEN
        RAISE EXCEPTION 'tenant_id, name, and identity_urn are required';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM identity.tenants t WHERE t.id = p_tenant_id AND t.status = 'active') THEN
        RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_tenant_id;
    END IF;

    IF p_environment_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM identity.environments e WHERE e.id = p_environment_id AND e.tenant_id = p_tenant_id
    ) THEN
        RAISE EXCEPTION 'Environment % does not belong to tenant %', p_environment_id, p_tenant_id;
    END IF;

    v_id := COALESCE(p_agent_id, gen_random_uuid());
    v_perms := COALESCE(p_permissions, '[]'::jsonb);

    PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

    INSERT INTO identity.agents (
        id, tenant_id, environment_id, name, framework,
        identity_urn, permissions, is_active, created_at, updated_at
    ) VALUES (
        v_id, p_tenant_id, p_environment_id, p_name, COALESCE(p_framework, 'custom'),
        p_identity_urn, v_perms, TRUE, v_now, v_now
    );

    RETURN QUERY
    SELECT a.id, a.tenant_id, a.environment_id, a.name, a.framework,
           a.identity_urn, a.permissions, a.is_active, a.created_at, a.updated_at
    FROM identity.agents a
    WHERE a.id = v_id;
END;
$$;

-- 16. admin_create_agent_api_key (authorized agent API key provisioning)
CREATE OR REPLACE FUNCTION identity.admin_create_agent_api_key(
    p_key_id uuid,
    p_agent_id uuid,
    p_tenant_id uuid,
    p_environment_id uuid,
    p_name character varying,
    p_key_prefix character varying,
    p_key_hash character varying,
    p_scopes jsonb,
    p_expires_at timestamp with time zone
)
RETURNS TABLE (
    id uuid,
    tenant_id uuid,
    agent_id uuid,
    environment_id uuid,
    key_prefix character varying,
    name character varying,
    scopes jsonb,
    is_active boolean,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    superseded_by_id uuid,
    last_used_at timestamp with time zone,
    created_at timestamp with time zone
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = identity, pg_temp
AS $$
DECLARE
    v_id uuid;
    v_now timestamp with time zone := clock_timestamp();
    v_scopes jsonb;
BEGIN
    IF p_tenant_id IS NULL OR p_agent_id IS NULL OR p_key_prefix IS NULL OR p_key_hash IS NULL THEN
        RAISE EXCEPTION 'tenant_id, agent_id, key_prefix, and key_hash are required';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM identity.tenants t WHERE t.id = p_tenant_id AND t.status = 'active') THEN
        RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_tenant_id;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM identity.agents a WHERE a.id = p_agent_id AND a.tenant_id = p_tenant_id) THEN
        RAISE EXCEPTION 'Agent % does not belong to tenant %', p_agent_id, p_tenant_id;
    END IF;

    IF p_environment_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM identity.environments e WHERE e.id = p_environment_id AND e.tenant_id = p_tenant_id
    ) THEN
        RAISE EXCEPTION 'Environment % does not belong to tenant %', p_environment_id, p_tenant_id;
    END IF;

    v_id := COALESCE(p_key_id, gen_random_uuid());
    v_scopes := COALESCE(p_scopes, '["actions:propose", "actions:read"]'::jsonb);

    PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

    INSERT INTO identity.api_keys (
        id, tenant_id, agent_id, environment_id, key_prefix, key_hash,
        name, scopes, is_active, expires_at, created_at
    ) VALUES (
        v_id, p_tenant_id, p_agent_id, p_environment_id, p_key_prefix, p_key_hash,
        COALESCE(p_name, 'Agent API Key'), v_scopes, TRUE, p_expires_at, v_now
    );

    RETURN QUERY
    SELECT k.id, k.tenant_id, k.agent_id, k.environment_id, k.key_prefix,
           k.name, k.scopes, k.is_active, k.expires_at, k.revoked_at,
           k.superseded_by_id, k.last_used_at, k.created_at
    FROM identity.api_keys k
    WHERE k.id = v_id;
END;
$$;

-- Ownership assignment to dedicated role (never postgres or proofrail_migrator)
ALTER FUNCTION identity.verify_admin_authorization(text, character varying, text, uuid, uuid) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.lookup_api_key_by_prefix(VARCHAR) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.record_api_key_last_used(UUID) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.lookup_user_for_auth(VARCHAR, UUID) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.record_user_login_attempt(UUID, UUID, BOOLEAN) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.lookup_user_memberships(UUID) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.lookup_user_membership(UUID, UUID) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.lookup_invitation_by_token_hash(VARCHAR) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.claim_user_invitation(VARCHAR, UUID, VARCHAR, UUID) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.claim_user_invitation(VARCHAR, UUID, VARCHAR, UUID, VARCHAR, VARCHAR) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.admin_assign_membership(UUID, VARCHAR, VARCHAR, VARCHAR, text, VARCHAR, UUID) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.admin_update_membership_status(UUID, UUID, VARCHAR, VARCHAR, text) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.admin_deactivate_user_account(UUID, UUID, text) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.admin_revoke_invitation(UUID, UUID, text) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.admin_revoke_api_key(UUID, UUID, text, UUID) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.admin_create_invitation(uuid, uuid, character varying, character varying, character varying, text, uuid, timestamp with time zone) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.admin_create_agent(uuid, uuid, uuid, character varying, character varying, character varying, jsonb, text) OWNER TO proofrail_identity_fn_owner;
ALTER FUNCTION identity.admin_create_agent_api_key(uuid, uuid, uuid, uuid, character varying, character varying, character varying, jsonb, timestamp with time zone, text) OWNER TO proofrail_identity_fn_owner;

-- Restrictive ACLs: Revoke all from PUBLIC; grant sensitive lookups strictly to proofrail_auth
CALL identity.configure_function_acl('identity.verify_admin_authorization(text,character varying,text,uuid,uuid)', true, false);
CALL identity.configure_function_acl('identity.lookup_user_for_auth(character varying,uuid)', false, true);
CALL identity.configure_function_acl('identity.lookup_user_memberships(uuid)', false, true);
CALL identity.configure_function_acl('identity.lookup_user_membership(uuid,uuid)', false, true);
CALL identity.configure_function_acl('identity.lookup_api_key_by_prefix(character varying)', false, true);
CALL identity.configure_function_acl('identity.record_api_key_last_used(uuid)', true, true);
CALL identity.configure_function_acl('identity.record_user_login_attempt(uuid,uuid,boolean)', true, true);
CALL identity.configure_function_acl('identity.lookup_invitation_by_token_hash(character varying)', true, true);
CALL identity.configure_function_acl('identity.claim_user_invitation(character varying,uuid,character varying,uuid)', true, true);
CALL identity.configure_function_acl('identity.claim_user_invitation(character varying,uuid,character varying,uuid,character varying,character varying)', true, true);
CALL identity.configure_function_acl('identity.admin_assign_membership(uuid,character varying,character varying,character varying,text,character varying,uuid)', true, false);
CALL identity.configure_function_acl('identity.admin_update_membership_status(uuid,uuid,character varying,character varying,text)', true, false);
CALL identity.configure_function_acl('identity.admin_deactivate_user_account(uuid,uuid,text)', true, false);
CALL identity.configure_function_acl('identity.admin_revoke_invitation(uuid,uuid,text)', true, false);
CALL identity.configure_function_acl('identity.admin_revoke_api_key(uuid,uuid,text,uuid)', true, false);
CALL identity.configure_function_acl('identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,text,uuid,timestamp with time zone)', true, false);
CALL identity.configure_function_acl('identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb,text)', true, false);
CALL identity.configure_function_acl('identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone,text)', true, false);

-- ===========================================================================
-- DATABASE ROLE PRIVILEGE AUDIT MATRIX
-- ===========================================================================
-- Table Privilege Summary:
-- | Table Name                      | proofrail_migrator | proofrail_identity_fn_owner | proofrail_app                  | proofrail_auth                 |
-- |---------------------------------|--------------------|-----------------------------|--------------------------------|--------------------------------|
-- | identity.users                  | ALL (Table Owner)  | SELECT, INSERT, UPDATE      | SELECT (non-sensitive cols),   | SELECT (non-sensitive cols)    |
-- |                                 |                    |                             | UPDATE (full_name, updated_at) | (ZERO DML)                     |
-- | identity.tenant_memberships     | ALL (Table Owner)  | SELECT, INSERT, UPDATE, DEL | SELECT (non-sensitive cols)    | NONE (ZERO PRIVILEGES)         |
-- | identity.user_invitations       | ALL (Table Owner)  | SELECT, INSERT, UPDATE      | SELECT (excl hash) (ZERO DML)  | NONE (ZERO PRIVILEGES)         |
-- | identity.api_keys               | ALL (Table Owner)  | SELECT, INSERT, UPDATE      | SELECT (excl hash) (ZERO DML)  | NONE (ZERO PRIVILEGES)         |
-- | identity.agents                 | ALL (Table Owner)  | SELECT, INSERT, UPDATE      | SELECT (ZERO DML)              | NONE (ZERO PRIVILEGES)         |
-- | identity.internal_auth_secrets   | ALL (Table Owner)  | SELECT, INSERT, UPDATE      | NONE (ZERO PRIVILEGES)         | NONE (ZERO PRIVILEGES)         |
-- | identity.consumed_assertion_nonces| ALL (Table Owner)| SELECT, INSERT, DELETE      | NONE (ZERO PRIVILEGES)         | NONE (ZERO PRIVILEGES)         |
-- | identity.tenants                | ALL (Table Owner)  | SELECT                      | SELECT, INSERT (column-level)  | SELECT (non-sensitive cols)    |
-- | identity.environments           | ALL (Table Owner)  | SELECT                      | SELECT, INSERT (column-level)  | NONE (ZERO PRIVILEGES)         |
-- | identity.organizations          | ALL (Table Owner)  | SELECT                      | SELECT, INSERT (column-level)  | NONE (ZERO PRIVILEGES)         |
