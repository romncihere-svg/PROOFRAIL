# PROOFRAIL — Final Implementation Readiness & Verification Matrix

## 1. Executive Implementation Status

PROOFRAIL has completed its comprehensive architecture review, defect remediation pass, and cross-document reconciliation. All foundational architecture specifications (14 documents) and Architectural Decision Records (8 ADRs) have been updated to reflect an unambiguous, technically verified baseline.

The platform is formally certified as **Architecture-Complete and Ready for Milestone 0 Implementation**, subject to the prerequisites, test suites, infrastructure dependencies, and accepted limitations defined herein.

> [!CAUTION]
> Architectural documentation defines design intent, structural models, and protocol invariants. **No distributed systems guarantee is declared proven merely because it appears in this documentation.** All runtime guarantees must be empirically verified via the automated test suites defined in Section 7 before production deployment.

---

## 2. Category 1: Documented Architectural Decisions

The following architectural decisions have been formally designed, reviewed, and reconciled across all platform documentation and ADRs:

| Decision ID | Domain | Specification & Reconciled Design | Primary Documents |
| :---: | :--- | :--- | :--- |
| **DEC-01** | **Architectural Topology** | In-process Modular Monolith in Python 3.12+ (FastAPI + AsyncIO), partitioned into strict domain packages with boundary enforcement via `import-linter` and `mypy --strict`. | `ARCHITECTURE.md`, `SYSTEM_DESIGN.md` |
| **DEC-02** | **Durable Orchestration** | All asynchronous workflows (approvals, mutations, polling verification, compensation) delegated to Temporal Server. Deterministic event-sourced workflow execution. | `ARCHITECTURE.md`, `SYSTEM_DESIGN.md`, `ADR 0004` |
| **DEC-03** | **Persistence Engine** | PostgreSQL 16+ with engine-enforced multi-tenancy via Row-Level Security (`app.current_tenant_id`). Dedicated schemas for execution, policy, approval, and evidence. | `DATABASE_SCHEMA.md`, `SECURITY_MODEL.md` |
| **DEC-04** | **Four-Tier Identity & DB Uniqueness** | Disentangled identities: `action_id` (UUIDv7 business lifecycle), `invocation_id` (caller attempt token enforced via `UNIQUE (tenant_id, invocation_id)`), `operation_id` (authoritative UUIDv7 downstream idempotency key enforced via `UNIQUE (tenant_id, operation_id)`), `attempt_number` (telemetry counter). | `ADR 0005`, `API_SPECIFICATION.md`, `DATABASE_SCHEMA.md` |
| **DEC-05** | **Authoritative Operation ID & Mismatched Payloads** | Authoritative UUIDv7 `operation_id` generated at API Gateway Ingress Handler, persisted in PostgreSQL before workflow dispatch, and passed downstream across all activity retries. Conflicting DB defaults removed. Submitting an existing `invocation_id` with a different payload hash (RFC 8785) is rejected with `HTTP 409 Conflict` (`IDEMPOTENCY_PAYLOAD_MISMATCH`). | `API_SPECIFICATION.md`, `DATABASE_SCHEMA.md`, `ADR 0005` |
| **DEC-06** | **Two-Phase Verification** | Decoupled mutation execution (Phase 1) from out-of-band ground-truth verification (Phase 2). External HTTP 200 returns or agent affirmations are never trusted as proof of state commit. | `ADR 0004`, `VERIFICATION_AND_RECOVERY.md` |
| **DEC-07** | **Verification Timeout Separation** | Deterministic state mismatch (`VERIFICATION_FAILED`) triggers 3-Tier Compensation. Inconclusive polling expiration (`VERIFICATION_TIMED_OUT`) transitions strictly to `MANUAL_INTERVENTION_REQUIRED` and never triggers automatic compensation. | `VERIFICATION_AND_RECOVERY.md`, `ADR 0004` |
| **DEC-08** | **Quarantine State Nature** | `MANUAL_INTERVENTION_REQUIRED` is strictly a non-terminal / suspended state. Automated worker loops are halted; ordinary workers cannot resume execution. Resolvable only by authorized operators via `OPERATOR_REVERIFY`, `OPERATOR_COMPENSATE`, or `OPERATOR_RECONCILE_MANUAL`. | `VERIFICATION_AND_RECOVERY.md`, `EXECUTION_LIFECYCLE.md` |
| **DEC-09** | **Standardized API Duplicate & Failover Semantics** | Active in-flight or pending actions return `HTTP 409 Conflict` (with `Retry-After: 5`); completed actions replay `HTTP 200 OK` (with `Idempotency-Replayed: true`); rejected/failed actions preserve terminal status (`HTTP 403` / `HTTP 502`). New async proposals return `HTTP 202 Accepted`. Ingress freeze returns `HTTP 503 Service Unavailable` (`X-Proofrail-State: INGRESS_FROZEN`). HTTP 425 removed everywhere. Retries never create duplicate approvals or mutations. | `API_SPECIFICATION.md`, `ADR 0005`, `DEVELOPMENT_ROADMAP.md` |
| **DEC-10** | **Two-Stream Evidence Architecture** | Stream A (Keyed BLAKE3-MAC in PostgreSQL append-only ledger), Stream B (Sanitized JSONB in operational DB), Stream C (Ephemeral 14-day AES-256-GCM encrypted raw captures in S3). Permanent tables never retain unredacted bodies. | `ADR 0006`, `SECURITY_MODEL.md`, `DATABASE_SCHEMA.md` |
| **DEC-11** | **Genuinely Destroyable Crypto-Shredding (Two-Stage Lifecycle)** | Raw captures in Stream C encrypted under dedicated named keys in HashiCorp Vault Transit (`transit/keys/rec-{tenant_id}-{action_id}`) provisioned with `{"deletion_allowed": true}`. Plaintext and wrapped DEKs are NEVER stored in PostgreSQL. S3 bucket does not use long-term compliance mode Object Lock; versioning purge enforced. Two-stage erasure receipts: Stage 1 `ACTIVE_SYSTEM_ERASURE_COMPLETE` immediately upon Vault key & S3 object deletion; Stage 2 `PERMANENT_CRYPTOGRAPHIC_DESTRUCTION` upon 14-day rolling backup retention expiration. Verified via `GET /api/v1/evidence/{id}/shred-status`. | `ADR 0006`, `DATABASE_SCHEMA.md`, `DEPLOYMENT_ARCHITECTURE.md` |
| **DEC-12** | **Fail-Closed Redaction** | Sanitizer failures on malformed or regex-timeout input quarantine payload with `{"error": "REDACTION_FAILED_PAYLOAD_QUARANTINED"}`. Sensitive data never silently leaks into operational JSONB. | `SECURITY_MODEL.md`, `ENGINEERING_REQUIREMENTS.md` |
| **DEC-13** | **Ed25519 Signing Specification** | Merkle manifests signed via supported Ed25519 providers: HashiCorp Vault Transit, AWS CloudHSM (via PKCS#11), or GCP Cloud KMS, with AWS KMS (`ECC_NIST_P256`) as documented fallback. Documented signing, verification, rotation, and compromise recovery. | `ADR 0006`, `SECURITY_MODEL.md`, `DEPLOYMENT_ARCHITECTURE.md` |
| **DEC-14** | **Explicit Fencing-Row Locking Protocol** | Two-tier coordination in `execution.fencing_coordination`: monotonic generator (`global_action_fencing`) + active fence (`action:{action_id}`). Sequences removed from production. Pre-dispatch commitment required. TX 2 (`EXECUTING`) and all protected mutations explicitly acquire `SELECT ... FOR SHARE` on `action:{action_id}`, validate token in application, execute protected update, and assert `ROWCOUNT == 1`. Eliminates TX1-to-TX2 race and deadlocks. | `ADR 0005`, `DATABASE_SCHEMA.md`, `EXECUTION_LIFECYCLE.md` |
| **DEC-15** | **3-Tier Compensation Hierarchy** | Compensations classified into `SAFE_CLEANUP`, `GATED_COMPENSATION`, and `QUARANTINE_AND_ISOLATE`. Automatic destructive deletion of stateful cloud/database resources prohibited. | `VERIFICATION_AND_RECOVERY.md`, `SYSTEM_DESIGN.md` |
| **DEC-16** | **MCP Tool Safe Suspension** | Multi-hour human approvals return intermediate suspension completion to MCP host with tracking ID, preventing client timeouts in Claude Desktop or Cursor. | `ARCHITECTURE.md`, `API_SPECIFICATION.md` |
| **DEC-17** | **Universal Controlled Egress Proxy, Durable Dispatch Gate & Positive Proxy Isolation** | All outbound mutations across **all target capability classes (Class 1, Class 2, and Class 3)** must route through `proofrail-egress-proxy`. Worker pods have zero direct internet access (`0.0.0.0/0` DENY). Eliminates the post-authorization commit race via a durable per-action dispatch gate (`execution.action_dispatch_gates`) using a standardized 5-step transmission sequence (`TX_AUTHORIZE_GATE` $\to$ `CONNECTING` $\to$ `TX_START_TRANSMISSION` $\to$ socket write $\to$ `TX_RELEASE_GATE`). Formally distinguishes three non-atomic events: Event 1 (Durable authorization commit in PostgreSQL WAL, state `TRANSMISSION_AUTHORIZED`), Event 2 (First local OS socket write), and Event 3 (Remote target receipt/execution). Heartbeat lease expiration is NEVER treated as proof of process death. A gate in `TRANSMISSION_AUTHORIZED` or `TRANSMITTED_AMBIGUOUS` must NEVER be released solely because the target appears unmutated. Releasing a quarantined gate strictly requires verifying the **Standardized 4-Part Evidence Bundle**: 1) Positive Execution-Environment Isolation (Hard Process Termination with PID ESRCH + cgroup deletion, Live Network Isolation with eBPF/FORWARD drop bound to Pod UID & CEP ID + conntrack flush + TCP RST + boundary drop metric verified, or Node STONITH); 2) Credential Containment Evidence (Dynamic Vault lease or OAuth session token revoked for `:journal_id` as mandatory defense-in-depth; explicitly not a substitute for process/network isolation); 3) Target Reconciliation Evidence (Phase 2 out-of-band probe confirms unmutated target state); and 4) Transactional Authorization & Audit Evidence (`TX_RELEASE_GATE(status='IDLE')` or `OPERATOR_RECONCILE_MANUAL`). If isolation cannot be proven, the gate remains permanently locked in `TRANSMITTED_AMBIGUOUS` and subsequent mutations are blocked. | `EXECUTION_LIFECYCLE.md`, `SYSTEM_DESIGN.md`, `DATABASE_SCHEMA.md`, `DEPLOYMENT_ARCHITECTURE.md`, `FINAL_ARCHITECTURE_DECISIONS.md` |
| **DEC-18** | **Endpoint-Specific Provider Capability Declarations** | Broad provider-wide classification without endpoint evidence is prohibited. All Class 1 and Class 2 adapters must register granular per-endpoint declarations defining header name, idempotency scope, retention window, payload mismatch status, concurrent duplicate behavior, response replay semantics, and conditional write preconditions. | `EXECUTION_LIFECYCLE.md`, `SYSTEM_DESIGN.md`, `API_SPECIFICATION.md` |

---

## 3. Category 2: Guarantees That Still Require Implementation Testing

The following capabilities are specified in architecture but represent **empirical hypotheses and operational invariants that must be validated through automated test suites in code**:

| Test ID | Guarantee Under Verification | Required Validation Procedure & Assertions | Status |
| :---: | :--- | :--- | :---: |
| **VAL-01** | **Ingress Concurrency Safety** | Fire 100 concurrent requests with identical `invocation_id` and payload within 10ms. Assert exactly 1 receives `HTTP 202 Accepted` and 99 receive `HTTP 409 Conflict`. Zero duplicate operations or approval requests. | *Requires M1 CI Testing* |
| **VAL-02** | **Mismatched Payload Rejection** | Submit proposal with `invocation_id` and payload A. Submit second proposal with same `invocation_id` and payload B. Assert second request returns `HTTP 409 Conflict` (`IDEMPOTENCY_PAYLOAD_MISMATCH`). | *Requires M1 CI Testing* |
| **VAL-03** | **Activity Key Invariance** | Simulate TCP RST on Attempt 1. Assert Temporal Attempt 2 transmits the exact same persisted UUIDv7 `operation_id` in downstream `Idempotency-Key` header. | *Requires M1 CI Testing* |
| **VAL-04** | **Transactional Fencing Concurrency & Contention** | Blast 50–500 concurrent transactions executing `UPDATE execution.fencing_coordination ... RETURNING current_token`. Measure lock wait times and throughput. Assert uniqueness, strictly monotonic increase, zero regression, and rejection of stale tokens. Non-contiguous committed tokens from worker crashes are safely accepted. | *Requires M0 CI Testing* |
| **VAL-05** | **Explicit Row-Locking Protocol Across Mutation Paths** | Execute all protected state updates (`EXECUTING`, `MUTATION_APPLIED`, `RECOVERING`, `RECONCILED`) using `SELECT ... FOR SHARE`. Assert `current_token != :token` aborts transaction, raises `StaleFencingTokenError`, and leaves database state untouched. | *Requires M0 CI Testing* |
| **VAL-06** | **Stale Worker Post-Lease Expiry** | Pause execution worker past 15s Redis lease TTL. Advance counter and commit update with Worker B. Wake paused worker and assert its conditional commit is rejected. | *Requires M1 CI Testing* |
| **VAL-07** | **Quarantine Worker Block** | Place action in `MANUAL_INTERVENTION_REQUIRED`. Verify automated Temporal workers cannot advance workflow. Workflow must wait on operator signal. Direct worker update attempts fail. | *Requires M2 CI Testing* |
| **VAL-08** | **Verification Timeout Non-Rollback** | Simulate verification polling timeout. Assert transition to `VERIFICATION_TIMED_OUT` $\to$ `MANUAL_INTERVENTION_REQUIRED`. Assert compensating saga is **not** scheduled. | *Requires M2 CI Testing* |
| **VAL-09** | **Fail-Closed Redaction** | Inject unparseable binary data and high-entropy credit card strings into proposal. Assert JSONB contains quarantine error marker and no plaintext leaks. | *Requires M1 CI Testing* |
| **VAL-10** | **Two-Stage Crypto-Shredding Verification (Simulated & Physical)** | Ingest Actions 1 and 2 with raw captures in S3. Verify `deletion_allowed: true`. Delete Action 1's key in Vault. Verify Stage 1 receipt (`ACTIVE_SYSTEM_ERASURE_COMPLETE`, Vault 404, decrypt 404/400, S3 404). CI: Advance virtual clock by 14 days; assert Stage 2 receipt (`PERMANENT_CRYPTOGRAPHIC_DESTRUCTION`). Staging/DR: Audit physical Vault Raft snapshot files and S3 backup manifests; prove physical absence of DEKs. | *Requires M1 CI & Staging Testing* |
| **VAL-11** | **Failover Hard Isolation & 5 Recovery Gates** | Trigger forced primary failover. Assert Gate 1 (old primary power/network cut, read-only set), Gate 2 (worker termination $\le 5$s, 0 pollers, 0 Redis leases, egress proxy drop 100%, OAuth tokens revoked $\le 2$s), Gate 3 (+1M counter seed & sync quorum), Gate 4 (in-flight action reconciliation sweep), Gate 5 (ingress un-freeze & traffic restore). Advancing counter does not protect non-cooperating external APIs. | *Requires M3 Chaos Testing* |
| **VAL-12** | **Throughput & Lock Contention Benchmarks** | Execute reproducible Locust benchmarks on AWS `c6i.xlarge` + Aurora Serverless v2. Measure global counter row lock contention under 50–500 connections. Empirically measure whether Single-Node Ingress achieves 250–400 req/sec with P95 $\le 35\text{ms}$. Figures marked strictly as hypotheses. | *Requires M3 Benchmark* |
| **VAL-13** | **Post-Commit Dispatch Race Safety by Target Class** | Pause Worker A after TX 2 commit (`EXECUTING`), commit TX 2 and dispatch with Worker B (token 11), resume Worker A and dispatch. Verify Class 1 (deduplication via `operation_id`), Class 2 (HTTP 412 Precondition Failed), and Class 3 (database fencing rejects TX 3, Phase 2 detects anomaly, quarantine in `MANUAL_INTERVENTION_REQUIRED`, zero auto-compensation). | *Requires M1 CI Testing* |
| **VAL-14** | **Standardized Socket Sequence & Pre-Transmission Cancellation** | Execute standardized sequence: `TX_AUTHORIZE_GATE` $\to$ `CONNECTING` (TCP/TLS handshake without HTTP payload) $\to$ pause before `TX_START_TRANSMISSION`. Advance fence to token 11 with Worker B. Assert Worker B revokes gate (`CANCELLED`); Worker A resumes, executes `TX_START_TRANSMISSION`, detects revocation, raises `DispatchGateRevokedError`, closes socket, and flushes zero bytes. | *Requires M1 CI Testing* |
| **VAL-15** | **Proxy Crash Recovery & Heartbeat Expiration** | Terminate proxy holding `AUTHORIZED` state via `SIGKILL`. Assert gate remains locked until 10s `heartbeat_expires_at` lease expires; reaper cleans up or replacement proxy reclaims gate cleanly without duplicate transmission. | *Requires M1 CI Testing* |
| **VAL-16** | **Active Transmission Lock & Fence Blocking** | Commit `TX_START_TRANSMISSION` (`TRANSMISSION_AUTHORIZED`). Attempt to register token 11 via Worker B. Assert `TX_REGISTER_FENCE` blocks and raises `ActiveTransmissionInProgressError`, preventing concurrent on-the-wire mutations. | *Requires M1 CI Testing* |
| **VAL-17** | **Live Network Isolation vs. Hard Termination Fencing & Evidence Bundle Verification** | Validate both isolation models via independent test fixtures collecting the full 4-part evidence bundle: Test A (live process with eBPF/FORWARD network quarantine, conntrack flushed, boundary drop verified, credential revoked, target state confirmed unmutated, safe gate release, and zero duplicate mutations upon SIGCONT) and Test B (hard termination with PID disappearance ESRCH, cgroup teardown, credential revoked, target state confirmed unmutated, safe gate release, without SIGCONT). Downstream HTTP 401 is asserted to not be relied upon as a stale-process barrier. | *Requires M1 CI Testing* |
| **VAL-18** | **Universal Proxy Routing Enforcement** | Assert 100% of outbound mutations across Class 1, Class 2, and Class 3 route through `proofrail-egress-proxy`. Assert direct worker internet egress is blocked by Kubernetes NetworkPolicy (`0.0.0.0/0` DENY). | *Requires M1 CI Testing* |

---

## 4. Category 3: Infrastructure-Dependent Guarantees

The following platform guarantees are strictly conditional upon the correct configuration and reliability of underlying cloud and host infrastructure. They cannot be guaranteed by application software alone:

```
┌────────────────────────────────────────────────────────────────────────┐
│                   INFRASTRUCTURE DEPENDENCY TAXONOMY                   │
├──────────────────────────┬─────────────────────────────────────────────┤
│ Platform Guarantee       │ Required Infrastructure Guarantees          │
├──────────────────────────┼─────────────────────────────────────────────┤
│ Monotonic Fencing Tokens │ PostgreSQL Synchronous Standby Replication: │
│                          │ • synchronous_commit = remote_apply         │
│                          │ • synchronous_standby_names = 'FIRST 1 ...' │
│                          │ • Zero-lag promotion rule via Patroni / Raft│
│                          │ • Ingress freeze & re-seed on forced failover│
├──────────────────────────┼─────────────────────────────────────────────┤
│ Tier-1 Fast-Lock Leases  │ Redis 7.2+ Single-Master / Cluster:         │
│                          │ • Bounded clock skew (Δclock ≪ lease_ttl)   │
│                          │ • appendfsync everysec persistence          │
│                          │ • Monotonic fencing token verification      │
├──────────────────────────┼─────────────────────────────────────────────┤
│ WORM Ledger Immutability │ Amazon S3 Object Lock (COMPLIANCE Mode):    │
│                          │ • Legal hold retention periods (1 to 7 yrs) │
│                          │ • AWS Root account governance lock          │
│                          │ • Multi-Region manifest replication         │
├──────────────────────────┼─────────────────────────────────────────────┤
│ Hardware Non-Repudiation │ Dedicated Cloud HSM / KMS:                  │
│                          │ • FIPS 140-2 Level 3 HSM key isolation      │
│                          │ • Hardware-enforced Ed25519 signing         │
│                          │ • Key access policies restricted to signer  │
└──────────────────────────┴─────────────────────────────────────────────┘
```

1. **PostgreSQL Fencing Durability:** Monotonic counter generation survives database crashes and primary failovers without counter regression **only if** synchronous replication with remote apply is configured and standbys are strictly evaluated for zero WAL lag prior to promotion. In an emergency forced asynchronous failover, an operational runbook (Ingress Freeze with HTTP 503, Worker Suspension, Counter Re-seeding via `current_token + 1000000`, and Safe Traffic Restoration) is mandatory before unfreezing ingress traffic.
2. **Redis Fast-Lock Expiration:** Redis TTL-based locks are susceptible to process pause (GC) race conditions if clock drift exceeds lease duration. Application-level safety depends on the secondary PostgreSQL fencing token check, not Redis locks alone.
3. **WORM Storage Integrity:** Evidence non-repudiation against privileged database administrators relies on Amazon S3 Object Lock in Compliance Mode. If S3 credentials or AWS root account protections are compromised, external immutability guarantees are void.

---

## 5. Category 4: Accepted Limitations & Explicit Boundaries

The following physical and distributed systems limitations are explicitly recognized and accepted as platform boundaries:

1. **Non-Cooperating Downstream External APIs:**
   - *Limitation:* External third-party APIs that do not accept version precondition headers (e.g., `If-Match: ETag`) or client-provided idempotency keys (`Idempotency-Key`) cannot be fenced or deduplicated by PROOFRAIL at the external boundary.
   - *Mitigation:* PROOFRAIL enforces read-before-write checks, prohibits blind retries on ambiguous outcomes, transitions immediately to `INDETERMINATE`, and relies on Phase 2 out-of-band state probes to detect duplicate commits.
2. **The Read-Before-Write Concurrency Window (TOCTOU):**
   - *Limitation:* Out-of-band read probes prior to mutation are non-atomic. A concurrent external actor can modify target state between the read probe and the write mutation.
   - *Mitigation:* Read-before-write is an optimization, not a distributed concurrency lock. Where native target conditional writes are unsupported, PROOFRAIL relies on post-execution verification and 3-Tier Compensation sagas.
3. **Eventual Consistency in Evidence Receipt Availability:**
   - *Limitation:* Evidence records are staged in `evidence.pending_events` and committed in micro-batches every 100ms to eliminate row-lock contention on tenant sequential hash chains.
   - *Mitigation:* Cryptographic evidence receipts are available $\approx 100\text{ms}$ after execution completes, rather than synchronously in the mutation response.
4. **Permanent Inability to Reconstruct Plaintext After GDPR Erasure:**
   - *Limitation:* When a GDPR Article 17 Right to Erasure request is fulfilled, the ephemeral encryption key is crypto-shredded and operational database rows are scrubbed.
   - *Mitigation:* Mathematical continuity of the ledger ($H_{i-1} \to H_i$) and platform digital signatures remain verifiable, but neither PROOFRAIL nor an auditor can reconstruct the deleted plaintext payload.
5. **Keyed Digests as Pseudonymized Personal Data:**
   - *Limitation:* Under GDPR Article 4(5) and European jurisprudence (CJEU Breyer), keyed BLAKE3-MAC digests remain legally classified as **pseudonymized personal data** while the tenant secret key exists. They are not anonymous data.
   - *Mitigation:* Strict key management, tenant key isolation, and crypto-shredding are required to maintain data protection compliance.
6. **No Blanket or Automatic Regulatory Compliance:**
   - *Limitation:* PROOFRAIL provides technical mechanisms that enable compliance with GDPR and PCI-DSS data minimization principles. It does not confer automatic legal compliance.
   - *Mitigation:* Compliance requires platform operators to configure appropriate retention schedules, KMS key policies, and operational audit procedures.

---

## 6. Exact Implementation Prerequisites (Before Milestone 0 Coding)

Before generating application code in Milestone 0, the following engineering prerequisites must be configured in the deployment environment:

1. **PostgreSQL 16 Engine Configuration:**
   - Enable extensions: `CREATE EXTENSION IF NOT EXISTS "uuid-ossp";` and `CREATE EXTENSION IF NOT EXISTS "pgcrypto";`.
   - Configure WAL replication parameters: `synchronous_commit = remote_apply` (or deploy on AWS Aurora with Multi-AZ cluster storage). Set `synchronous_standby_names = 'FIRST 1 (standby1, standby2)'`.
   - Verify fencing coordination table initialization: `execution.fencing_coordination` must contain `('global_action_fencing', 0)`. Sequences are removed from production.
   - Verify key registry: `evidence.ephemeral_vault_keys` table must be provisioned with RLS policies enabled.
2. **Redis 7.2 Configuration:**
   - Configure Redis AOF (Append-Only File) persistence with `appendfsync everysec`.
   - Set maxmemory policy: `volatile-lru`.
3. **Temporal Server Infrastructure:**
   - Standalone Temporal Server container (development) or Temporal Cloud namespace (staging/production).
   - Register custom search attributes: `TenantID`, `AgentID`, `ActionType`, `CorrelationID`.
4. **KMS / HSM Secrets Initialization:**
   - Generate per-tenant `TenantAuditSecret` in KMS for BLAKE3-MAC hashing.
   - Provision platform Ed25519 signing keypair in HashiCorp Vault Transit, AWS CloudHSM, or GCP Cloud KMS (or configure AWS KMS `ECC_NIST_P256` fallback).
5. **Python 3.12+ Toolchain Standards:**
   - Package manager: `uv` or `poetry`.
   - Static analysis: `ruff` (formatting and linting), `mypy --strict`, and `import-linter` (enforcing modular monolith boundaries).

---

## 7. Required Test Cases for Critical Platform Guarantees

The following test suites are mandatory in CI before any code can be promoted to staging or production:

### Test Suite 1: Distributed Idempotency & Concurrency Safety
- **Test TC-IDEM-01 (Concurrent Identical Submissions):**
  - *Procedure:* Fire 100 parallel asynchronous requests to `POST /api/v1/actions/propose` with identical `invocation_id` and payload within a 10ms window.
  - *Assertion:* Exactly one request receives `HTTP 202 Accepted`; exactly 99 requests receive `HTTP 409 Conflict` (with `Retry-After: 5`). Exactly one workflow is scheduled, and exactly one approval request exists in the database.
- **Test TC-IDEM-02 (Mismatched Payload Rejection):**
  - *Procedure:* Submit proposal with `invocation_id = "inv_1"` and payload `{"amount": 100}`. Submit second proposal with identical `invocation_id = "inv_1"` and payload `{"amount": 200}`.
  - *Assertion:* Second request is rejected with `HTTP 409 Conflict` (error: `IDEMPOTENCY_PAYLOAD_MISMATCH`, `Retry-After: 0`). Zero new workflows or database records created.
- **Test TC-IDEM-03 (Terminal Idempotent Replay):**
  - *Procedure:* Submit an action proposal; wait for `VERIFIED_SUCCESS`; submit the exact same proposal again.
  - *Assertion:* Response is `HTTP 200 OK` with header `Idempotency-Replayed: true`. Zero additional database attempts or external mutations are executed.
- **Test TC-IDEM-04 (Pending Approval Retry Safety):**
  - *Procedure:* Submit an action that enters `PENDING_APPROVAL`; retry the submission 5 times.
  - *Assertion:* All retries return `HTTP 409 Conflict` with the existing `approval_request_id`. Exactly ONE approval request exists in `approval.approval_requests`.
- **Test TC-IDEM-05 (Terminal Rejection / Failure Replay):**
  - *Procedure:* Submit an action that is rejected by policy (`REJECTED`) or fails verification (`VERIFICATION_FAILED`). Submit identical proposal again.
  - *Assertion:* Response preserves original terminal status (`HTTP 403 Forbidden` or `HTTP 502 Bad Gateway`) with `Idempotency-Replayed: true`.

### Test Suite 2: Fencing Durability & Stale Write Rejection
- **Test TC-FENCE-01 (Transactional Counter Concurrency & Monotonicity):**
  - *Procedure:* Fire 50 concurrent client threads executing `UPDATE execution.fencing_coordination SET current_token = current_token + 1 WHERE counter_name = 'global_action_fencing' RETURNING current_token`.
  - *Assertion:* Tokens returned are strictly monotonically increasing with zero collisions, deadlocks, or duplicate values. Committed tokens are NOT required to be contiguous.
- **Test TC-FENCE-02 (Committed-But-Unused Token Safety):**
  - *Procedure:* Worker A commits token acquisition ($T = 50$) and is immediately killed before executing `UPDATE execution.actions`. Worker B acquires token $T = 51$ and completes action. Worker A restarts and attempts to resume with token 50.
  - *Assertion:* Non-contiguous tokens ($50$ unused, $51$ committed) are accepted cleanly. Worker B's execution succeeds. Worker A's stale attempt with token 50 is rejected with `ROWCOUNT == 0`.
- **Test TC-FENCE-03 (Two-Connection Real-Transaction Suite - Tests A through E):**
  - *Test A (Lock Mutual Exclusion):* Session A acquires `FOR SHARE` on `action:X`; Session B attempts `FOR UPDATE` registration; asserts Session B blocks until Session A commits.
  - *Test B (Stale Mutation Rejection):* Session B registers newer token 11; Session A (token 10) executes `SELECT ... FOR SHARE`, reads 11 != 10, executes `ROLLBACK;`, and raises `StaleFencingTokenError`.
  - *Test C (The TX1-to-TX2 Race Elimination):* Worker A registers token 10 in TX 1; Worker B registers token 11 in TX 1; Worker A attempts TX 2 (`EXECUTING`) with token 10; Worker A reads `current_token = 11 != 10`, immediately aborts with `ROLLBACK;`, and NEVER dispatches the external mutation.
  - *Test D (Worker Crash Lock Release):* Worker A holds `FOR SHARE` on `action:X` and crashes (`conn_a.close()`); PostgreSQL aborts transaction and releases locks; Worker B immediately unblocks and succeeds.
  - *Test E (Comprehensive Protected Path Validation):* Asserts all protected mutation paths (TX 2 `EXECUTING`, TX 3 `MUTATION_APPLIED`, TX 3b `INDETERMINATE`, TX 4 `VERIFYING`, TX 5 terminal outcomes, attempt inserts, and reconciliation inserts) execute the identical 4-step row-locking protocol.
- **Test TC-FENCE-04 (Stale Worker After Lease Expiry):**
  - *Procedure:* Worker A acquires 15s Redis lease and fencing token 50. Worker A is paused via `SIGSTOP` for 20 seconds. Worker B acquires expired lock and fencing token 51, committing update. Worker A is un-paused (`SIGCONT`) and attempts database commit.
  - *Assertion:* Worker A's write returns `ROWCOUNT == 0` and is completely rejected.
- **Test TC-FENCE-05 (Forced Failover, Hard Primary Isolation & 5 Recovery Gates):**
  - *Procedure:* Trigger primary crash. Verify Gate 1 (STONITH / power kill on old primary, read-only set, port 5432 security group cut), Gate 2 (worker termination verified at 0 replicas within 5.0s, 0 Temporal pollers, 0 Redis leases, egress proxy drop 100%, OAuth tokens revoked $\le 2$s), Gate 3 (+1M counter re-seed & sync standby quorum), Gate 4 (in-flight action reconciliation sweep for `EXECUTING`, `MUTATION_APPLIED`, `INDETERMINATE`), and Gate 5 (health checks green, workers resume, ingress un-frozen).
  - *Assertion:* Zero split-brain writes on old primary; zero zombie mutations on non-cooperating APIs; zero token regression after failover.
- **Test TC-FENCE-06 (Post-Commit Dispatch Race Safety Across Target Classes):**
  - *Procedure:* Worker A acquires token 10 in TX 1, validates active fence, and commits TX 2 (`EXECUTING`), releasing all row locks. Worker A is paused before HTTP transmission. Worker B acquires token 11 in TX 1, validates active fence, commits TX 2 (`EXECUTING`), and dispatches to mock target. Worker A is un-paused and attempts stale dispatch.
  - *Assertion:*
    - *Class 1 Target (Idempotency Key):* Target receives identical authoritative UUIDv7 `operation_id`, deduplicates, and executes once. Worker A's TX 3 is rejected with `StaleFencingTokenError`. Phase 2 verifies success.
    - *Class 2 Target (Preconditions):* Worker B increments version/ETag. Worker A transmits stale precondition. Target rejects Worker A with `HTTP 412 Precondition Failed`. Zero stale mutation applied.
    - *Class 3 Target (Non-Cooperating):* Target executes duplicate mutation. Worker A's TX 3 is rejected by database fencing (`11 != 10`). Phase 2 independent verification detects state anomaly, transitions action to `INDETERMINATE` $\to$ `VERIFICATION_FAILED` $\to$ `MANUAL_INTERVENTION_REQUIRED` (quarantined), and asserts zero automated compensation sagas are scheduled.
- **Test TC-FENCE-07 (Standardized Socket Sequence & Revocation Before TX_START):**
  - *Procedure:* Worker A commits `TX_AUTHORIZE_GATE` with token 10 (`gate_state = 'AUTHORIZED'`, 10s heartbeat lease); completes TCP/TLS connection without sending HTTP payload (`CONNECTING`); pauses before `TX_START_TRANSMISSION`. Worker B commits token 11 via `TX_REGISTER_FENCE`, locking gate under `FOR UPDATE` and setting `gate_state = 'CANCELLED'`. Worker A un-pauses and executes `TX_START_TRANSMISSION`.
  - *Assertion:* Worker A detects `CANCELLED`, executes `ROLLBACK;`, raises `DispatchGateRevokedError(10, 11)`, closes TCP socket, and aborts. Target access logs prove zero HTTP request bytes received.
- **Test TC-FENCE-08 (Proxy Crash Holding Durable Gate & Lease Expiration):**
  - *Procedure:* Proxy pod terminates via `SIGKILL` after committing `TX_AUTHORIZE_GATE`. Advance virtual clock past 10-second `heartbeat_expires_at` lease window. Replacement proxy reclaims gate lease via conditional SQL.
  - *Assertion:* Orphaned gate lease does not cause permanent lock starvation. Retried request succeeds without duplicate dispatch.
- **Test TC-FENCE-09 (Recovery of Authorized Not-Transmitted Request):**
  - *Procedure:* Proxy pod crashes after `TX_AUTHORIZE_GATE` but before `TX_START_TRANSMISSION`. Worker retries dispatch to surviving proxy pod with identical token 10.
  - *Assertion:* Surviving proxy verifies `TX_START_TRANSMISSION` was never committed and `execution.egress_journal` has no entry; cleanly reclaims gate and transmits request exactly once.
- **Test TC-FENCE-10 (Fence Advancement Blocked While Transmission Authorized):**
  - *Procedure:* Proxy commits `TX_START_TRANSMISSION` (`gate_state = 'TRANSMISSION_AUTHORIZED'`) and begins streaming request bytes to mock target. Worker B attempts to register token 11 via `TX_REGISTER_FENCE`.
  - *Assertion:* Worker B's transaction acquires `FOR UPDATE` on gate, detects `TRANSMISSION_AUTHORIZED`, aborts with `ROLLBACK;`, and raises `ActiveTransmissionInProgressError(action_id, token=10)`. Token 11 is blocked from becoming active while transmission is authorized or on the wire.
- **Test TC-FENCE-11 (Ambiguous Request Blocks Subsequent Mutations):**
  - *Procedure:* Proxy writes journal entry, streams request, and target severs TCP connection before response headers arrive. Proxy commits `TX_RELEASE_GATE(status='TRANSMITTED_AMBIGUOUS')`. Subsequent worker attempts new dispatch or fence registration.
  - *Assertion:* Subsequent mutation or fence advancement is rejected with `ActionQuarantinedAmbiguousError`. Gate remains locked until reconciliation.
- **Test TC-FENCE-12A (Live Process Network Isolation & Mandatory Evidence Bundle Collection - Test A):**
  - *Procedure:* Proxy A commits `TX_START_TRANSMISSION` (`TRANSMISSION_AUTHORIZED`) and pauses via `SIGSTOP`. Proxy A is kept alive in memory. Clock advances past 10s `heartbeat_expires_at`. Proxy B marks gate `TRANSMITTED_AMBIGUOUS`. Target probe confirms state is unmutated. Premature gate release attempted and asserted to fail (`ProxyNetworkEnvironmentNotIsolatedError`). Test harness explicitly collects the mandatory 4-part gate-release evidence bundle:
    1. *Condition 1 (Live Network Isolation Evidence):* Applies eBPF endpoint quarantine (`DropAll=true`) and host `FORWARD` drop bound to Pod UID & CEP ID; flushes conntrack entries (`conntrack -D`); injects TCP RST (`ss -K`); asserts boundary drop metric incremented (> 0).
    2. *Condition 2 (Credential Containment Evidence - Mandatory Defense-in-Depth):* Revokes dynamic Vault credential lease or OAuth session token associated with `:journal_id` (explicitly noting it is defense-in-depth, not a substitute for process/network isolation).
    3. *Condition 3 (Target Reconciliation Evidence):* Phase 2 out-of-band probe confirms target state remains 100% unmutated.
    4. *Condition 4 (Transactional Authorization Evidence):* Reconciler executes `TX_RELEASE_GATE(status='IDLE')` under `FOR UPDATE` lock.
    Proxy B dispatches retried mutation. Proxy A is resumed via `SIGCONT` and attempts socket write.
  - *Assertion:* Premature release rejected (`ProxyNetworkEnvironmentNotIsolatedError`). Gate released only after all 4 mandatory evidence items are verified. Resumed Proxy A socket write fails (packet dropped at eBPF/FORWARD boundary / connection reset / EPIPE). Downstream HTTP 401 is NOT relied upon as a stale-process barrier; host network isolation is the physical barrier. Zero duplicate mutations reach target.
- **Test TC-FENCE-12B (Hard Process Termination & Mandatory Evidence Bundle Collection - Test B):**
  - *Procedure:* Proxy A commits `TX_START_TRANSMISSION` (`TRANSMISSION_AUTHORIZED`) and pauses via `SIGSTOP`. Clock advances past 10s `heartbeat_expires_at`. Proxy B marks gate `TRANSMITTED_AMBIGUOUS`. Hard termination executed via `SIGKILL` / `kubectl delete pod --grace-period=0 --force`. Premature gate release attempted prior to termination verification and asserted to fail. Test harness explicitly collects the mandatory 4-part gate-release evidence bundle:
    1. *Condition 1 (Hard Termination Evidence):* Asserts PID disappearance (`kill -0` ESRCH), container cgroup deletion (`/sys/fs/cgroup/...` removed), and Kubelet pod status `Terminated` (exit code 137).
    2. *Condition 2 (Credential Containment Evidence - Mandatory Defense-in-Depth):* Revokes dynamic Vault credential lease or OAuth session token associated with `:journal_id`.
    3. *Condition 3 (Target Reconciliation Evidence):* Phase 2 probe confirms target state remains 100% unmutated.
    4. *Condition 4 (Transactional Authorization Evidence):* Reconciler executes `TX_RELEASE_GATE(status='IDLE')` under `FOR UPDATE` lock.
    Proxy B dispatches retried mutation cleanly.
  - *Assertion:* Gate release succeeds only after all 4 mandatory evidence items (hard process death, credential containment, target reconciliation, transactional authorization) are verified. No SIGCONT attempted.
- **Test TC-FENCE-13 (Universal Proxy Routing Across All Target Classes):**
  - *Procedure:* Issue mutations targeting Class 1 (Stripe idempotency), Class 2 (S3 If-Match), and Class 3 (legacy REST). Attempt direct TCP socket creation from Temporal worker to external target.
  - *Assertion:* All requests across all 3 classes traverse `proofrail-egress-proxy`. Direct worker socket connection is blocked by Kubernetes NetworkPolicy (`0.0.0.0/0` DENY).

### Test Suite 3: Activity Idempotency & Stable Operation Keys
- **Test TC-ACT-01 (Attempt Key Invariance):**
  - *Procedure:* Configure mock target to simulate TCP RST on Attempt 1. Temporal retries the activity on Attempt 2.
  - *Assertion:* The downstream HTTP request in Attempt 1 and Attempt 2 carries the **identical** authoritatively generated UUIDv7 `operation_id` in the `Idempotency-Key` header.
- **Test TC-ACT-02 (Socket Drop Non-Retry on Non-Idempotent Target):**
  - *Procedure:* Simulate socket drop mid-POST on a Category C target lacking idempotency support.
  - *Assertion:* Activity raises `IndeterminateActivityError`. Temporal does **NOT** retry the mutation. Action transitions to `INDETERMINATE` and dispatches Phase 2 read probe.

### Test Suite 4: Verification Mismatch vs. Timeout Isolation
- **Test TC-VERIF-01 (Deterministic Mismatch Initiates Compensation):**
  - *Procedure:* Mock target returns HTTP 200 for refund, but read query deterministically returns `charge.status = "paid"`.
  - *Assertion:* Action transitions to `VERIFICATION_FAILED` and dispatches compensating saga.
- **Test TC-VERIF-02 (Inconclusive Timeout Quarantines Without Compensation):**
  - *Procedure:* Mock read query endpoint returns HTTP 504 continuously until polling deadline expires.
  - *Assertion:* Action transitions to `VERIFICATION_TIMED_OUT` $\to$ `MANUAL_INTERVENTION_REQUIRED`. **Compensating saga is NOT dispatched.** Resource is quarantined.
- **Test TC-VERIF-03 (Authorized Quarantine Exit Protocols):**
  - *Procedure:* Action is in `MANUAL_INTERVENTION_REQUIRED`. Authenticated operator calls `/api/v1/quarantine/{id}/resolve` with `OPERATOR_REVERIFY`. Mock target now returns valid state.
  - *Assertion:* Action transitions from `MANUAL_INTERVENTION_REQUIRED` to `VERIFIED_SUCCESS`. Evidence record is sealed.
- **Test TC-VERIF-04 (Ordinary Worker Blocked from Quarantine Resumption):**
  - *Procedure:* Action is in `MANUAL_INTERVENTION_REQUIRED`. Automated worker attempts to execute or transition action.
  - *Assertion:* Worker update rejected with conditional SQL failure or HTTP 403. Temporal workflow remains suspended in `workflow.wait_condition`.

### Test Suite 5: Privacy, Isolated Crypto-Shredding & Tamper Detection
- **Test TC-PRIV-01 (Fail-Closed Redaction):**
  - *Procedure:* Submit proposal containing unparseable binary sequences mixed with credit card strings.
  - *Assertion:* Operational JSONB field is set to `{"error": "REDACTION_FAILED_PAYLOAD_QUARANTINED"}`. Zero unredacted text appears in database logs.
- **Test TC-PRIV-02 (Two-Tier Crypto-Shredding: Simulated CI vs. Actual Staging Destruction):**
  - *Tier 1: Simulated Backup Retention Test (CI Suite):*
    - *Procedure:* Ingest Actions 1 and 2 with raw captures in S3. Verify `deletion_allowed: true`. Delete Action 1's key in Vault. Verify Stage 1 receipt (`ACTIVE_SYSTEM_ERASURE_COMPLETE`, Vault 404, decrypt 404/400, S3 404). Advance CI virtual clock by 14 days; assert Stage 2 receipt (`PERMANENT_CRYPTOGRAPHIC_DESTRUCTION`).
    - *Assertion:* Stage 1 returns `HTTP 410 Gone` with `historical_backups_purged: false`. Stage 2 returns `historical_backups_purged: true`. Action 2 decrypts cleanly.
  - *Tier 2: Actual Vault Raft & S3 Backup Destruction Verification (Staging / DR Suite):*
    - *Procedure:* Trigger real Vault Raft snapshot creation (`vault operator raft snapshot save`). Execute per-record key deletion. Advance cloud backup retention policy and execute scheduled snapshot pruning. Download physical Vault Raft snapshots and S3 backup archives after the 14-day window. Unpack snapshot catalogs and check storage entries.
    - *Assertion:* Named key `transit/keys/rec-{tenant_id}-{action_1_id}` is physically absent from all Raft snapshot blocks and S3 backup objects. Ephemeral S3 bucket confirms permanent deletion of all object versions with zero remaining version markers.
- **Test TC-PRIV-03 (Bit-Flip Tamper Detection):**
  - *Procedure:* Generate 500 evidence blocks. Directly update a historical payload hash in PostgreSQL via superuser raw query. Execute `proofrail-verify`.
  - *Assertion:* `proofrail-verify` halts at the tampered block, flags hash mismatch, and proves downstream chain invalidation.
