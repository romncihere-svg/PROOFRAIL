# PROOFRAIL — Final Architecture Review & Defect Resolution

## 1. Executive Summary

This document establishes the final engineering review and rigorous architectural corrections for the PROOFRAIL platform. Previous review cycles identified six critical architectural defects spanning distributed concurrency control, durable workflow orchestration, privacy engineering, state machine determinism, and API idempotency semantics.

This review systematically addresses and resolves all six defect areas, removing ungrounded claims, defining exact SQL and algorithmic mechanisms, reconciling cross-document contradictions, and establishing an unambiguous, technically defensible foundation for implementation.

---

## 2. Deep-Dive Defect Analysis & Resolutions

### 2.1 Defect 1: PostgreSQL Fencing Durability & Conditional SQL Protection

#### The Fallacy of "Mathematically Impossible" Sequence Regression
Previous documents erroneously claimed:
> *"Because PostgreSQL WAL enforces strict durability and atomic sequence increments across transactions, counter regression is mathematically impossible even under database primary failovers."*

In distributed systems, this statement is false. PostgreSQL sequences are logged to WAL, but standard streaming replication is **asynchronous** by default. If a primary crashes and an asynchronous replica is promoted before WAL containing the latest `nextval` updates has replicated, the newly promoted primary will serve stale sequence values. A newly generated fencing token on the promoted primary would regress ($T_{\text{new}} \le T_{\text{old}}$), allowing stale worker writes to succeed. Furthermore, PostgreSQL sequences default to `CACHE 32` in some configurations, losing blocks of numbers upon abnormal shutdown.

#### Required Replication and Promotion Guarantees
To guarantee monotonic fencing token durability across failovers:
1. **Authoritative Transactional Counter Row:** Fencing tokens are generated exclusively via the transactional counter row:
   ```sql
   UPDATE execution.fencing_coordination
   SET current_token = current_token + 1,
       updated_at = clock_timestamp()
   WHERE counter_name = 'global_action_fencing'
   RETURNING current_token;
   ```
   PostgreSQL sequences (`action_fencing_token_seq`) are explicitly removed from production architecture, requirements, and acceptance tests.
   - **Non-Contiguity Invariant:** Fencing tokens are required to be unique, strictly monotonically increasing, non-regressing under synchronous replication, and capable of rejecting stale writes. **Committed tokens are NOT required to be contiguous.** If a worker commits a token acquisition transaction and subsequently crashes before writing to `execution.actions`, that token remains committed-but-unused. The system safely accommodates transactional counter gaps (committed-but-unused tokens from crashed workers) without compromising concurrency safety.
2. **Synchronous Replication Topology:** The primary database must enforce synchronous replication with `synchronous_commit = remote_apply` and `synchronous_standby_names = 'FIRST 1 (standby1, standby2)'`, or utilize storage-level multi-AZ synchronous consensus replication (e.g., AWS Aurora 6-way quorum write across 3 Availability Zones). Unconditional monotonicity cannot be claimed under arbitrary asynchronous failovers.
3. **Forced Failover, Hard Split-Brain Isolation & 5-Gate Recovery Runbook:**
   In an emergency un-synchronized forced failover, PROOFRAIL enforces a 5-gate recovery runbook:
   - *Gate 1 (Hard Primary Isolation):* The old primary host is immediately isolated using STONITH / hypervisor power cutoff (AWS EC2 `StopInstances` / Patroni watchdog). PgBouncer immediately terminates all client connections to the old primary (`KILL CLIENTS`). If responsive, the old primary is forced into read-only mode (`ALTER SYSTEM SET default_transaction_read_only = on; SELECT pg_reload_conf();`), and network security groups sever port 5432 ingress to prevent split-brain writes.
   - *Gate 2 (Worker Quiescence & Egress Revocation):* In-flight worker pods are sent SIGTERM to halt executions.
     *Measurable Worker Isolation Criteria:* Worker pod count drops to `ready_replicas == 0` (`pgrep -c proofrail-worker == 0`) within 5.0 seconds of SIGTERM; Temporal Server confirms `pollers: []` on execution task queues; Redis script evicts all `lease:action:*` keys with verified zero remaining keys.
     *Measurable Egress Revocation Criteria:* Vault immediately revokes all dynamic worker credentials (`vault lease revoke -prefix proofrail/creds/downstream-targets/`); Egress gateway applies `EgressDropAll` network policy (canary TCP probe confirms 100% packet drop); downstream OAuth tokens revoked via API within $\le 2.0$ seconds.
     *Critical Boundary:* Advancing the internal database fencing counter **does NOT protect non-cooperating external APIs** (e.g., payment gateways ignoring version tokens). Protection of non-cooperating targets relies strictly on worker isolation, egress credential cutoff, and out-of-band reconciliation.
   - *Gate 3 (Counter Re-Seeding & Standby Quorum):* On the newly promoted primary, the fencing counter baseline is advanced by a safety margin:
     ```sql
     UPDATE execution.fencing_coordination
     SET current_token = current_token + 1000000,
         last_reseeded_at = clock_timestamp(),
         updated_at = clock_timestamp()
     WHERE counter_name = 'global_action_fencing'
     RETURNING current_token;
     ```
     Synchronous standby replication (`synchronous_commit = remote_apply`, `synchronous_standby_names = 'FIRST 1 (standby1, standby2)'`) is established and verified.
   - *Gate 4 (In-Flight Action Reconciliation Sweep):* Before traffic resumes, an automated sweep queries all actions in `EXECUTING`, `MUTATION_APPLIED`, and `INDETERMINATE`. Phase 2 out-of-band verification probes are dispatched to external targets to reconcile ground-truth state before replaying or resuming. Unresolvable actions transition to `MANUAL_INTERVENTION_REQUIRED`.
   - *Gate 5 (Safe Traffic Restoration):* Health checks return green, worker polling loops are resumed, and the API Gateway un-freezes ingress (`X-Proofrail-State: OPERATIONAL`).

#### Pre-Dispatch Commit Ordering & Explicit Fencing-Row Locking Protocol
Before transmitting any mutation over the network, the worker executes a strict two-stage database commit. In PostgreSQL, `UPDATE ... FROM` clauses do not acquire row locks; mutations must execute explicit row-level locking:

1. **Token Allocation & Conflicting Registration (TX 1):**
   Worker advances `global_action_fencing` and upserts `action:{action_id}` in `execution.fencing_coordination` with an exclusive row lock (`FOR UPDATE`) committed to WAL.
2. **Action Transition to EXECUTING (TX 2) & The TX1-to-TX2 Race Elimination:**
   Worker executes the explicit locking protocol:
   ```sql
   BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;
   -- 1. Explicitly acquire FOR SHARE lock on active fence
   SELECT current_token FROM execution.fencing_coordination WHERE counter_name = 'action:' || :action_id FOR SHARE;
   -- 2. Validate token in application: IF current_token != :fencing_token THEN ROLLBACK; RAISE StaleFencingTokenError; END IF;
   -- 3. Protected update:
   UPDATE execution.actions SET status = 'EXECUTING', last_fencing_token = :fencing_token, updated_at = clock_timestamp()
   WHERE id = :action_id AND last_fencing_token < :fencing_token AND status = 'PROPOSED';
   -- 4. Validate ROWCOUNT == 1 and COMMIT;
   COMMIT;
   ```
   **TX1-to-TX2 Race Resolution:** If Worker A registers token 10 in TX 1, pauses, and Worker B registers token 11 in TX 1 before Worker A executes TX 2, Worker A executes `SELECT ... FOR SHARE`, reads `current_token = 11 != 10`, immediately aborts, and **NEVER dispatches the external mutation**.
3. Outbound dispatch occurs **only after** TX 1 and TX 2 are committed.
   - **Post-Commit Dispatch Race Boundary & Target Capability Taxonomy:**
     - **PostgreSQL Row Locks Cease to Exist Upon TX 2 Commit:** When TX 2 commits, all database locks are released. Internal database locks cannot prevent an operating system network socket from transmitting TCP packets after commit. Universal exactly-once execution without target support is impossible.
     - *Class 1 (Native Idempotency Key Targets - e.g. Stripe, OpenAI):* Stable UUIDv7 `operation_id` passed downstream as `Idempotency-Key`. Downstream idempotency engine deduplicates; zero duplicate execution.
     - *Class 2 (Native Versioned / Precondition Targets - e.g. AWS S3 If-Match, DynamoDB ConditionExpression):* Preconditions enforced natively by target. Stale worker is rejected with `HTTP 412 Precondition Failed`. Zero duplicate mutation applied.
     - *Class 3 (Non-Cooperating Legacy REST):* Exactly-once execution is impossible. Mitigated by pre-flight Just-In-Time (JIT) egress check, short Redis lease (15s), and Gate 2 credential cut. If duplicate mutation occurs: database fencing rejects Worker A's TX 3 (`StaleFencingTokenError`), Phase 2 verification detects external state anomaly, and action transitions to `INDETERMINATE` $\to$ `VERIFICATION_FAILED` $\to$ `MANUAL_INTERVENTION_REQUIRED` (quarantined). Automated compensation is strictly prohibited.

#### Explicit Fencing-Row Locking Across All Protected Mutations
Every subsequent protected mutation (TX 3 `MUTATION_APPLIED`, TX 3b `INDETERMINATE`, attempts, verification, recovery, quarantine) executes the identical 4-step row-locking protocol:
1. `SELECT current_token FROM execution.fencing_coordination WHERE counter_name = 'action:' || :action_id FOR SHARE;`
2. Compare `current_token == :fencing_token`; rollback on mismatch.
3. Execute protected update.
4. Validate `ROWCOUNT == 1` and `COMMIT;`.

- **Execution & Deadlock Rule:** All transactions acquire locks in canonical order: `execution.fencing_coordination` (`FOR SHARE` for mutations; `FOR UPDATE` for fence registration) $\to$ `execution.actions` (`FOR UPDATE`) $\to$ child tables (`action_attempts`, `reconciliation_jobs`). This acyclic acquisition order strictly eliminates deadlocks. Retry policy: exponential backoff with full jitter ($50\text{ms}$ base, max $500\text{ms}$, 3 retries).
- **Downstream Reality:** Fencing tokens protect internal PROOFRAIL database state and cooperating downstream systems (e.g., APIs supporting `If-Match: ETag` or conditional SQL writes). PROOFRAIL explicitly removes any claim that database fencing protects non-cooperating external APIs that ignore version tokens. Database fencing cannot cancel an external request already sent over the network.

---

### 2.2 Defect 2: Temporal Activity Idempotency & Stable Operation Identity

#### The Attempt Key Drift Flaw
Previous documentation specified deriving downstream idempotency headers as:
$$\text{Idempotency-Key} = \text{"\{action\_id\}\_\{attempt\_number\}"}$$
This design introduced a fatal distributed systems bug: **Attempt Key Drift**.
If Attempt 1 transmits an HTTP POST to Stripe, the payment gateway processes the charge, but a network disconnect drops the HTTP response headers. Temporal catches the timeout and schedules Attempt 2. If Attempt 2 derives its key as `{action_id}_2`, Stripe sees a *brand new* idempotency key, executes a second charge, and double-bills the customer!

#### The Four-Tier Identity Architecture
PROOFRAIL strictly decouples four distinct identity layers:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         FOUR-TIER IDENTITY MAPPING                          │
├─────────────────────┬───────────────────┬───────────────────────────────────┤
│ Identity Layer      │ Field Name        │ Architectural Scope & Purpose     │
├─────────────────────┼───────────────────┼───────────────────────────────────┤
│ 1. Action Identity  │ `action_id`       │ Overarching business lifecycle    │
│                     │                   │ submitted by the agent (UUIDv7).  │
├─────────────────────┼───────────────────┼───────────────────────────────────┤
│ 2. Invocation Identity `invocation_id`  │ Caller turn/attempt token. Retries│
│                     │                   │ with same ID represent same turn. │
├─────────────────────┼───────────────────┼───────────────────────────────────┤
│ 3. Operation Identity `operation_id`    │ Stable UUID passed downstream as  │
│                     │                   │ Idempotency-Key across retries.   │
├─────────────────────┼───────────────────┼───────────────────────────────────┤
│ 4. Attempt Identity │ `attempt_number`  │ Monotonic execution counter (1,2) │
│                     │                   │ strictly for telemetry & logs.    │
└─────────────────────┴───────────────────┴───────────────────────────────────┘
```

1. **Operation Identity & Database Uniqueness Enforcement:**
   - The downstream API receives `operation_id` (an authoritative UUIDv7 generated by the API Gateway Ingress Handler, persisted in PostgreSQL before workflow dispatch, and passed to Temporal workflow arguments).
   - Database uniqueness is strictly enforced per tenant:
     ```sql
     CONSTRAINT uq_actions_tenant_operation UNIQUE (tenant_id, operation_id),
     CONSTRAINT uq_actions_tenant_invocation UNIQUE (tenant_id, invocation_id)
     ```
   - Attempt 1, Attempt 2, and Attempt 3 all pass the **identical** `operation_id`. Stripe, AWS, and GitHub deduplicate the request natively.
   - **Mismatched Payload Rejection:** If an incoming proposal submits an existing `invocation_id` with a different payload (RFC 8785 canonical hash mismatch), the request is immediately rejected with `HTTP 409 Conflict` (error: `IDEMPOTENCY_PAYLOAD_MISMATCH`, `Retry-After: 0`). No workflow, operation, or approval request is created.
   - **Concurrency Safety:** Atomic database insertion combined with Tier-1 Redis fast-locking (`SET NX PX` on `idem:{tenant_id}:{invocation_id}`) ensures that concurrent retries cannot produce separate operations or duplicate approval requests.
2. **Ambiguous Network Outcome Handling:**
   - **Category A (Native Idempotency Key Supported):** If a network timeout or 504 occurs, Temporal Activity retries safely using the stable `operation_id`.
   - **Category B / C (Target Lacks Idempotency Support):** The activity **refuses to blind-retry**. It raises `IndeterminateActivityError`, halts activity retries, marks the action `INDETERMINATE`, and delegates resolution to the Phase 2 out-of-band verification probe.
3. **The Read-Before-Write Concurrency Race:**
   - A read probe executed prior to mutation is non-atomic (Time-of-Check to Time-of-Use / TOCTOU). Concurrent external actors can modify target state between the read probe and the write mutation.
   - PROOFRAIL documents that read-before-write is an optimization, not a concurrency lock. Where native target conditional writes (`If-Match`) are unsupported, PROOFRAIL relies on post-execution verification and 3-Tier Compensation rather than assuming read-before-write prevents all duplicate writes.

---

### 2.3 Defect 3: Evidence Privacy, Schema Reconciliation & Fail-Closed Redaction

#### Schema Contradiction Elimination
In the initial schema, `execution.action_attempts` contained columns:
`raw_request JSONB, raw_response JSONB, request_headers JSONB, response_headers JSONB`.
This directly contradicted `ADR 0006`, which stated that raw customer data and authentication tokens must never be permanently stored in relational database tables.

#### The Reconciled Data Lifecycle & Storage Matrix

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         DATA RETENTION & PRIVACY MATRIX                     │
├────────────────────┬──────────────────────────────────────┬─────────────────┤
│ Data Element       │ Storage Location                     │ Retention Policy│
├────────────────────┼──────────────────────────────────────┼─────────────────┤
│ Sanitized Payload  │ `execution.actions` (JSONB)          │ Operational     │
│ & Headers          │ `execution.action_attempts` (JSONB)  │ (Tenant Defined)│
├────────────────────┼──────────────────────────────────────┼─────────────────┤
│ Keyed Wire Digest  │ `evidence.evidence_records`          │ Permanent       │
│ (BLAKE3-MAC)       │ (PostgreSQL Partitioned Table)       │ (Immutable)     │
├────────────────────┼──────────────────────────────────────┼─────────────────┤
│ Ephemeral Raw      │ Amazon S3 Encrypted Bucket           │ Ephemeral       │
│ Forensic Capture   │ (AES-256-GCM envelope per-record DEK)│ (14-Day Purge)  │
├────────────────────┼──────────────────────────────────────┼─────────────────┤
│ Periodic Merkle    │ Amazon S3 Object Lock                │ Long-Term WORM  │
│ Signed Manifests   │ (COMPLIANCE Mode)                    │ (1 to 7 Years)  │
└────────────────────┴──────────────────────────────────────┴─────────────────┘
```

#### Fail-Closed Redaction & Genuinely Independently Destroyable Per-Record Crypto-Shredding
To prevent silent leakage of sensitive PII or credentials, and fulfill GDPR Article 17 without side-effects:
1. **The Fallacy of Database-Level Key Zeroing:**
   Previous designs stored wrapped DEKs in PostgreSQL and relied on SQL `UPDATE wrapped_dek = 0`. This is vulnerable:
   - PostgreSQL MVCC retains the old row with valid `wrapped_dek` in heap dead tuples.
   - The initial `INSERT` is permanently preserved in WAL archives, streaming replicas, EBS snapshots, and logical dumps (`pg_dump`).
   - If the tenant KEK is active, an attacker with an archived WAL segment or backup can unwrap the DEK and decrypt the ciphertext!
2. **KMS/Vault-Isolated Per-Record Key Architecture:**
   - **Zero Key Bytes in PostgreSQL:** Plaintext and wrapped DEKs are NEVER stored in PostgreSQL heap, WAL, or backups.
   - **Dedicated Named Key Resource:** Each raw payload in Stream C is encrypted under an isolated named key in HashiCorp Vault Transit (`transit/keys/rec-{tenant_id}-{action_id}`) or CloudHSM.
   - The database table `evidence.ephemeral_vault_keys` stores strictly non-secret metadata (`kms_key_path`, `s3_uri`, `iv`, `auth_tag`, `is_shredded`).
3. **Vault Transit Configuration, S3 Invariants & Two-Stage Erasure Receipts:**
   - Keys provisioned with `{"deletion_allowed": true}`.
   - S3 Storage Invariants: Ephemeral captures bucket must not use long-term Compliance Mode Object Lock that blocks 14-day deletion. If S3 versioning is enabled, deletion workers must call `DeleteObject` with explicit `VersionId` or configure lifecycle rule `NoncurrentVersionExpiration: 14 days`.
   - On Article 17 erasure: PROOFRAIL sends `DELETE /v1/transit/keys/rec-{tenant_id}-{action_id}` and deletes S3 ciphertext. Active memory keyring and Raft active storage immediately purge key bytes.
   - **Two-Stage Erasure Verification (`GET /api/v1/evidence/{action_id}/shred-status`):**
     * *Stage 1 (Immediate Active Erasure):* Emits signed receipt with `erasure_stage: "ACTIVE_SYSTEM_ERASURE_COMPLETE"`, `historical_backups_purged: false`. Asserts Vault GET returns 404, active decryption `POST /v1/transit/decrypt/...` returns 404/400 ("key not found"), S3 HeadObject returns 404, and Stream A ledger remains unbroken.
     * *Stage 2 (Permanent Backup Destruction):* Achieved once time $T \ge T_{\text{erasure}} + 14\text{ days}$. Pre-deletion Vault Raft snapshots, WAL archives, and EBS snapshots are expunged from cold storage. Emits signed receipt with `erasure_stage: "PERMANENT_CRYPTOGRAPHIC_DESTRUCTION"`, `historical_backups_purged: true`.
   - Unrelated records and the tenant root KEK are untouched and fully operational.
4. **Fail-Closed Sanitization Policy:**
   - If the PII/secret sanitizer encounters an unparseable payload, regex timeout, or decoding exception:
     * The payload is **NOT** written to database JSONB.
     * The JSONB field is set to: `{"error": "REDACTION_FAILED_PAYLOAD_QUARANTINED", "timestamp": "..."}`.
     * Raw capture is written to S3 *only if* KMS encryption succeeds; otherwise, it is dropped entirely.
     * P0 security alert emitted. Sensitive data never silently passes through to operational logs.
5. **Keyed Digests as Pseudonymized Data:** Keyed BLAKE3-MAC digests in Stream A are legally **pseudonymized personal data** under GDPR Article 4(5) (not anonymous data).
6. **Supported Ed25519 Signing Providers:** Standard AWS KMS does not support Ed25519 signing. Production signing is implemented via HashiCorp Vault Transit (`ed25519`), AWS CloudHSM via PKCS#11 (`CKM_EDDSA`), or GCP Cloud KMS (`EC_SIGN_ED25519`), with AWS KMS `ECC_NIST_P256` as documented fallback.
7. **No Blanket Compliance Claims:** Architecture provides technical controls enabling compliance with GDPR Article 17 and PCI-DSS; no automatic legal compliance is claimed.

---

### 2.4 Defect 4: Verification State Machine & Timeout Separation

#### Strict Separation of Mismatch vs. Timeout
Conflating an actual state mismatch with an inconclusive timeout causes catastrophic automated rollbacks against valid, committed mutations. PROOFRAIL strictly separates these two states:

```mermaid
flowchart TD
    Verifying["VERIFYING (Phase 2 Read Probe)"] --> Result{"Probe Outcome"}
    
    Result -->|State Matches Assertion| Success["VERIFIED_SUCCESS\n(Terminal Success -> Seal Evidence)"]
    Result -->|State Explicitly Mismatches| Mismatch["VERIFICATION_FAILED\n(Deterministic Failure)"]
    Result -->|Deadline Expired Inconclusive| Timeout["VERIFICATION_TIMED_OUT\n(Inconclusive Outcome)"]
    
    Mismatch --> CompTaxonomy["Dispatch 3-Tier Compensation\n(SAFE_CLEANUP, GATED, or QUARANTINE)"]
    Timeout --> Quarantine["Transition to MANUAL_INTERVENTION_REQUIRED\n(Quarantine Resource; Do NOT auto-compensate!)"]
```

1. **`VERIFICATION_FAILED` (Deterministic Failure):**
   - The probe verified that the target system is reachable and its state explicitly does not match the assertion predicate (e.g., account balance was not modified, or target returned 404 Not Found).
   - Because failure is confirmed, this state safely initiates the 3-Tier Compensation engine.
2. **`VERIFICATION_TIMED_OUT` (Inconclusive Timeout):**
   - The polling window expired without positive confirmation or definitive failure (e.g., downstream read replica lag, read API throttling).
   - **Invariant:** A timeout must **NEVER** automatically trigger compensating transactions. Rolling back an action whose outcome is unknown risks refunding a charge that was never debited or destroying an active production server.
   - The action transitions strictly to `MANUAL_INTERVENTION_REQUIRED`.
   - **Nature of State:** `MANUAL_INTERVENTION_REQUIRED` is strictly a **quarantined / suspended (non-terminal)** state. Automated worker loops are halted (`workflow.wait_condition` on operator signal). Ordinary workers are prohibited from resuming execution or updating state.

#### Authorized Quarantine Exit Protocol
An action in `MANUAL_INTERVENTION_REQUIRED` can be resolved only by an authenticated operator with role `admin` or `security_lead` via one of three authorized transitions:
- **`OPERATOR_REVERIFY`:** Re-dispatches Phase 2 verification probes. If ground truth is now observable (eventual consistency resolved), transitions to `VERIFIED_SUCCESS`.
- **`OPERATOR_COMPENSATE`:** Human inspects target out-of-band, determines mutation was partially applied or failed, and explicitly authorizes the compensating saga $\to$ transitions to `RECOVERING` $\to$ `RECONCILED`.
- **`OPERATOR_RECONCILE_MANUAL`:** Human manually fixes target state out-of-band and records a digitally signed administrative audit note $\to$ transitions directly to `RECONCILED`.

---

### 2.5 Defect 5: API Idempotency & Lifecycle Reconciliation

#### Unified Duplicate Request Contract
To ensure `API_SPECIFICATION.md`, `ADR 0005`, and `DEVELOPMENT_ROADMAP.md` agree completely:

| Action State When Duplicate Arrives | HTTP Status Code | Response Headers | Response Body | System Side-Effect |
| :--- | :---: | :--- | :--- | :--- |
| **`PROPOSED` / `EXECUTING`** | `HTTP 409 Conflict` | `Retry-After: 5`<br>`Location: /api/v1/actions/{id}` | Problem Details JSON indicating action is in progress. | None. Existing execution continues uninterrupted. |
| **`PENDING_APPROVAL`** | `HTTP 409 Conflict` | `Retry-After: 5`<br>`Location: /api/v1/actions/{id}` | Problem Details JSON indicating action is awaiting human sign-off with `approval_request_id`. | **None. Retries NEVER create duplicate approval requests.** |
| **`VERIFIED_SUCCESS`** | `HTTP 200 OK` | `Idempotency-Replayed: true` | Original execution result, verification result, and evidence block hash. | None. Cached verified outcome replayed. |
| **`REJECTED` (Policy / Human)** | `HTTP 403 Forbidden` | `Idempotency-Replayed: true` | Original rejection details and policy rule ID. | None. Cached rejection replayed. |
| **`VERIFICATION_FAILED`** | `HTTP 502 Bad Gateway` | `Idempotency-Replayed: true` | Deterministic verification mismatch details and recovery status. | None. Cached failure replayed. |

---

### 2.6 Defect 6: Cross-Document Consistency Verification

All 14 architecture specifications and 8 ADRs were subjected to a line-by-line audit to confirm that technical mechanisms exist in the specifications, schema DDL, and state diagrams:
1. **Schema DDL:** Verified that `action_attempts` excludes raw payloads and contains `sanitized_request`, `sanitized_response`, `wire_payload_digest`, and `fencing_token`.
2. **Fencing SQL:** Verified that the explicit fencing-row locking protocol (`SELECT ... FOR SHARE`, application comparison, protected update, rowcount validation) is documented across `SYSTEM_DESIGN.md`, `DATABASE_SCHEMA.md`, and `EXECUTION_LIFECYCLE.md`.
3. **State Machine Invariants:** Verified that `VERIFICATION_TIMED_OUT` exists in `DATABASE_SCHEMA.md`, `SYSTEM_DESIGN.md`, and `EXECUTION_LIFECYCLE.md`.
4. **Roadmap Acceptance Criteria:** Verified that Milestone 1 requires `HTTP 409` for in-flight/pending actions and `HTTP 200 (Idempotency-Replayed: true)` for terminal actions.

---

### 2.7 Performance Benchmark Requirements & Global Counter Row Contention
PROOFRAIL retains the single global transactional counter row (`global_action_fencing`) for monotonic token generation across workers and failover events. All performance claims are formally marked as **unverified design hypotheses** requiring benchmark validation:
1. **Counter-Row Lock Contention Benchmarks:**
   - Benchmark `UPDATE execution.fencing_coordination SET current_token = current_token + 1 WHERE counter_name = 'global_action_fencing' RETURNING current_token` under 50, 100, 250, and 500 concurrent connections.
   - Measure P50, P95, and P99 lock acquisition wait times (`pg_stat_activity` wait event `Lock:tuple`).
   - Hypothesis: AWS `c6i.xlarge` + Aurora PostgreSQL can sustain up to 1,500 token allocations/sec before counter row lock wait exceeds 15ms.
2. **Authoritative Action Fence Lock Wait Time:**
   - Measure lock latency on `SELECT ... WHERE counter_name = 'action:' || :id FOR SHARE` during peak mutation load.
3. **End-to-End Ingress Throughput Hypotheses:**
   - Single-node ingress: hypothesized 250–400 req/sec per 4 vCPU node (P95 $\le 35\text{ms}$).
   - Multi-node cluster: hypothesized 1,200–1,800 req/sec across 5 stateless web nodes. All throughput claims must be validated in M3 load testing.
