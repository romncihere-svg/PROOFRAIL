# PROOFRAIL — Principal Architecture Design

## 1. Executive Summary & Architectural Mission

PROOFRAIL is a production-grade AI Action Verification, Safety, and Recovery Infrastructure platform. It acts as an authoritative, zero-trust execution and verification proxy positioned between autonomous AI agents and enterprise systems of record (e.g., Stripe, AWS, GitHub, Salesforce, PostgreSQL, internal RPC microservices).

```
┌─────────────────────────────────┐
│       Autonomous AI Agent       │ (LangChain, Claude Desktop, AutoGen, Custom Loop)
└────────────────┬────────────────┘
                 │ 1. Action Proposal (REST / MCP) [invocation_id]
                 ▼
┌────────────────────────────────────────────────────────────────────────┐
│                        PROOFRAIL CONTROL PLANE                         │
│                                                                        │
│  [API Gateway] ──► [Auth & Tenant] ──► [Policy Engine & Risk Scoring]  │
│         │                                        │                     │
│         │ (Deterministic Hash & Invocation Key)  ▼                     │
│         ▼                             [Human-in-the-Loop Gate]         │
│  [Idempotency & Lease Guard]                     │                     │
│         │                                        ▼                     │
│         └───────────────► [Durable Temporal Orchestrator]              │
│                           (Binds stable operation_id)                  │
│                                        │                               │
│                         ┌──────────────┴──────────────┐                │
│                         ▼                             ▼                │
│             [Fenced Sandboxed Mutation]    [Independent Verifier]      │
│             (Conditional SQL Guard)        (Out-of-Band State Query)   │
│                         │                             │                │
│                         ▼                             ▼                │
│             [3-Tier Compensation Saga]     [Two-Stream Ledger]         │
└─────────────────────────┼─────────────────────────────┼────────────────┘
                          │                             │
                 2. Controlled Mutation         3. Out-of-Band State Query
                 (Stable operation_id)                  │
                          ▼                             ▼
                 ┌──────────────────────────────────────────────┐
                 │          Enterprise System of Record         │
                 │      (APIs, Databases, Cloud Services)       │
                 └──────────────────────────────────────────────┘
```

The fundamental problem PROOFRAIL solves: **An AI agent's internal reasoning trace or affirmative output ("Action succeeded") cannot be trusted as factual evidence of state change in the real world.** LLMs hallucinate success, dropped network sockets produce phantom failures, and downstream asynchronous queues drop jobs after returning HTTP 200 OK. PROOFRAIL guarantees that actions are authorized, deduplicated, durably executed, independently verified against external ground-truth state, safely recovered upon failure, and immutably recorded in a tamper-evident audit ledger.

---

## 2. Overall System Architecture Diagram

```mermaid
flowchart TD
    subgraph ClientLayer ["Client & Ingress Layer"]
        AgentREST["AI Agent / Framework\n(REST API / SDK)"]
        AgentMCP["MCP Host\n(Claude / Cursor / IDE)"]
        OperatorUI["Operator Dashboard\n(React / TypeScript)"]
    end

    subgraph GatewaySubsystem ["Ingress & Gateway Subsystem (FastAPI)"]
        Ingress["API Gateway / Router\n(/api/v1)"]
        MCPProxy["MCP Server Adapter\n(stdio / SSE with Safe Suspension)"]
        AuthModule["Auth & Tenant Isolation\n(API Keys / JWT / RBAC / RLS)"]
        IdemTier1["Tier-1 Idempotency Guard\n(Redis Fast-Lock & Lease Heartbeat)"]
        PolicyEngine["Policy & Risk Evaluator\n(In-Process CEL Engine)"]
    end

    subgraph OrchestrationSubsystem ["Durable Orchestration Subsystem (Temporal)"]
        WorkflowEngine["Temporal Workflow Server\n(Cluster / Managed)"]
        ExecWorker["Action Execution Worker\n(temporalio.worker)"]
        VerifWorker["Independent Verification Worker\n(temporalio.worker)"]
        RecoveryWorker["Reconciliation & Recovery Worker\n(temporalio.worker)"]
        BatchCommitter["Evidence Micro-Batch Committer\n(100ms Chaining Worker)"]
    end

    subgraph PersistenceSubsystem ["State & Evidence Persistence (PostgreSQL + Redis)"]
        RedisCluster[("Redis 7.2+\nFast-Locks & Cache")]
        PostgresPrimary[("PostgreSQL 16+\nPrimary Relational Store\n(Tenants, Actions, Policies, Fencing Counter)")]
        PendingStaging[("PostgreSQL 16+\nevidence.pending_events\n(Unchained Staging)")]
        PostgresAudit[("PostgreSQL 16+\nevidence.evidence_records\n(Immutable Chained Partition)")]
        ObjectStore[("S3 Object Lock (Compliance Mode)\nSigned Merkle Roots & Ephemeral Vault")]
        CloudKMS["HashiCorp Vault / CloudHSM / GCP KMS\n(Master Key Encryption & Ed25519 Signing)\nFallback: AWS KMS (ECC_NIST_P256)"]
    end

    subgraph ExternalTargets ["External Systems of Record"]
        ExtAPI1["Payment Gateways\n(Stripe, Adyen)"]
        ExtAPI2["Cloud Infrastructure\n(AWS, GCP, K8s)"]
        ExtAPI3["Enterprise Systems\n(GitHub, Salesforce, Jira)"]
        ExtDB["Corporate Databases\n(PostgreSQL, Snowflake)"]
    end

    %% Ingress Connections
    AgentREST -->|HTTP/JSON (invocation_id)| Ingress
    AgentMCP -->|JSON-RPC 2.0 (Safe Suspension)| MCPProxy
    OperatorUI -->|HTTPS / WSS| Ingress
    MCPProxy --> Ingress

    %% Gateway Pipeline
    Ingress --> AuthModule
    AuthModule --> IdemTier1
    IdemTier1 <-->|SET NX PX 15000| RedisCluster
    IdemTier1 --> PolicyEngine
    PolicyEngine <-->|Read Rules / Cache| PostgresPrimary

    %% Durable Dispatch
    PolicyEngine -->|Start Workflow| WorkflowEngine
    WorkflowEngine --> ExecWorker
    WorkflowEngine --> VerifWorker
    WorkflowEngine --> RecoveryWorker

    %% Fencing Coordination
    ExecWorker <-->|UPDATE fencing_coordination RETURNING current_token| PostgresPrimary

    %% Worker Execution & Mutation
    ExecWorker -->|1. Idempotent Mutation (Stable operation_id)| ExtAPI1
    ExecWorker -->|1. Idempotent Mutation (Stable operation_id)| ExtAPI2
    ExecWorker -->|1. Idempotent Mutation (Stable operation_id)| ExtAPI3
    ExecWorker -->|1. Idempotent Mutation (Stable operation_id)| ExtDB

    %% Independent Verification
    VerifWorker -.->|2. Out-of-Band State Query| ExtAPI1
    VerifWorker -.->|2. Out-of-Band State Query| ExtAPI2
    VerifWorker -.->|2. Out-of-Band State Query| ExtAPI3
    VerifWorker -.->|2. Out-of-Band State Query| ExtDB

    %% Recovery / Compensation
    RecoveryWorker -->|3-Tier Compensation| ExtAPI1
    RecoveryWorker -->|3-Tier Compensation| ExtAPI2

    %% State and Evidence Recording
    ExecWorker -->|Conditional SQL Update & Fencing Token| PostgresPrimary
    VerifWorker -->|Record Ground Truth Attestation| PostgresPrimary
    RecoveryWorker -->|Record Recovery Outcome| PostgresPrimary
    VerifWorker -->|Stage Event| PendingStaging
    
    %% Micro-batch committer
    BatchCommitter <-->|Read Pending & Lock Tenant| PendingStaging
    BatchCommitter -->|Bulk Chain Append| PostgresAudit
    BatchCommitter -.->|Hourly Signed Merkle Root| ObjectStore
    BatchCommitter <-->|Sign Root Manifest| CloudKMS

    %% Human Approval Path
    OperatorUI -.->|Signal Approval / Rejection| WorkflowEngine
```

---

## 3. Technology Stack Selection & Concrete Justifications

| Technology | Purpose in PROOFRAIL | Operational Cost & Footprint | Alternative Evaluated | Why PROOFRAIL Chose This Stack |
| :--- | :--- | :--- | :--- | :--- |
| **Python 3.12+ & FastAPI** | Core API Gateway, ingestion, policy engine, and worker runtime. | Low to moderate memory footprint (~80MB per worker process); high developer velocity; native async I/O. | Go, Rust, Node.js/TypeScript | Rich ecosystem compatibility with all AI agent libraries, Pydantic v2 performance, async concurrency, and rapid single-engineer implementation. |
| **PostgreSQL 16+** | Single authoritative persistence engine for relational entities, fencing coordination counters, JSONB payloads, and append-only audit ledgers. | Standard managed RDS/Cloud SQL instance or local container (~150MB RAM). | MongoDB, DynamoDB, Amazon QLDB | Full ACID compliance, robust Row-Level Security (RLS) for multi-tenancy, GIN-indexed JSONB for dynamic payloads, and trigger-enforced immutability. |
| **SQLAlchemy 2.0 & Alembic** | Type-safe asynchronous ORM and deterministic database migration manager. | Zero runtime operational overhead (Python library). | Prisma, Tortoise-ORM, raw SQL | Industry-standard enterprise ORM with full AsyncIO support, strict typing, complex relation handling, and rock-solid Alembic migrations. |
| **Redis 7.2+** | Tier-1 distributed idempotency fast-locking with lease heartbeats, short-lived session caching, and rate limiting. | Extremely low (~20-50MB RAM); sub-millisecond in-memory operations. | PostgreSQL row-locks, Memcached | Prevents high-concurrency database lock contention on identical concurrent agent requests; supports atomic TTL-based locking. |
| **Temporal** | Durable execution engine for multi-step workflows, long-running human approvals, verification polling, and sagas. | Requires Temporal Server container and worker pools (~200MB RAM locally); managed Temporal Cloud available for zero-ops prod. | Celery, BullMQ, custom DB polling state machines | Eliminates edge-case state machine bugs; built-in durable timers, signal-driven approvals, deterministic replay, and automatic transient failure retry. |
| **React 18+ & TypeScript** | Enterprise operator dashboard for real-time action tracking, approval queues, policy management, and audit verification. | Static SPA assets hosted on CDN/Nginx; negligible server compute cost. | Vue, Next.js SSR, Retool | Ubiquitous enterprise dashboard ecosystem, rich component libraries (shadcn/ui, TanStack Table), strict type safety, zero server-side rendering complexity. |
| **OpenTelemetry (OTel)** | Distributed tracing and telemetry instrumentation across gateway, workflows, and external adapters. | Lightweight OTel collector container; standard W3C TraceContext propagation. | Datadog agent, Jaeger standalone, proprietary SDKs | Vendor-neutral industry standard; allows exporting to Prometheus, Jaeger, Grafana Tempo, Datadog, or Honeycomb without code changes. |
| **Prometheus & Grafana** | Metrics collection, time-series storage, alerting rules, and operational visualization dashboards. | Lightweight monitoring stack (~300MB RAM total); highly efficient metric scraping. | CloudWatch, Datadog | Open-source, reproducible, self-hostable monitoring stack with declarative Grafana dashboards and Prometheus alert configurations. |
| **Docker & Docker Compose** | Reproducible local development and single-command integration test environments. | Developer laptop resources (~1-2GB RAM for complete stack). | Vagrant, bare-metal virtualenv | Single command (`docker compose up`) brings up FastAPI, Temporal, PostgreSQL, Redis, and Jaeger for instant local testing. |
| **Kubernetes (Helm)** | Production deployment architecture for horizontal scaling of stateless web and worker pods. | Standard cloud managed Kubernetes (EKS, GKE, AKS). | ECS, Nomad, Serverless (Lambda) | Standard enterprise deployment model; enables independent horizontal pod autoscaling (HPA) for HTTP ingress vs. Temporal background workers. |

---

## 4. Fundamental Execution Guarantees & Distributed Systems Boundaries

### 4.1 The Myth of "End-to-End Exactly-Once" External Execution
In a distributed environment communicating over TCP/HTTP with heterogeneous third-party APIs (Stripe, GitHub, AWS, custom customer REST endpoints), **true end-to-end exactly-once mutation is mathematically impossible without a two-phase commit (2PC) protocol supported by every downstream service.**
- If PROOFRAIL sends an HTTP request to an external service and the TCP connection drops before the HTTP response headers arrive, PROOFRAIL cannot know whether the external system processed the mutation or dropped it.
- Claiming "exactly-once execution" across external systems is an engineering fallacy.

### 4.2 PROOFRAIL's Concrete Guarantees (The Four-Layer Taxonomy)

```
┌────────────────────────────────────────────────────────────────────────┐
│                   PROOFRAIL DISTRIBUTED GUARANTEE TAXONOMY             │
├──────────────────────────┬─────────────────────────────────────────────┤
│ Layer 1: Ingress Gateway │ At-Least-Once Delivery                      │
│                          │ (Client retries accepted; dedup via Nonce)  │
├──────────────────────────┼─────────────────────────────────────────────┤
│ Layer 2: Orchestration   │ Exactly-Once State Transition               │
│                          │ (Temporal event-sourced durable consensus)  │
├──────────────────────────┼─────────────────────────────────────────────┤
│ Layer 3: Network Egress  │ At-Least-Once Network Transmission          │
│                          │ (TCP socket retries across network borders) │
├──────────────────────────┼─────────────────────────────────────────────┤
│ Layer 4: External Effect │ System-Dependent Effect Boundary:           │
│                          │ • Category A (Idempotent API): Exactly-Once │
│                          │ • Category B (Non-Idempotent): At-Least-Once│
│                          │ • Category C (Blind Mutation): Indeterminate│
└──────────────────────────┴─────────────────────────────────────────────┘
```

---

## 5. Architectural Trade-offs & Analysis

### 5.1 Fencing Authority: Transactional Coordination, Durability & Replication Parameters
- **Two-Tier Fencing Coordination Source:** Generated exclusively via transactional counter rows in `execution.fencing_coordination`:
  1. `global_action_fencing`: Cluster-wide monotonic token generator.
  2. `action:{action_id}`: Authoritative active fence for each action.
  PostgreSQL sequences are explicitly removed from production fencing.
- **Non-Contiguity Invariant:** Fencing tokens are required to be unique, strictly monotonic, non-regressing under synchronous replication, and capable of rejecting stale writes. **Committed tokens are NOT required to be contiguous.** If a worker commits token acquisition and crashes before writing the action, that token is committed-but-unused. Transactional counter gaps (committed-but-unused tokens from crashed workers) are safely accommodated.
- **Pre-Dispatch Commit Invariant:** Token allocation, active fence registration (`action:{action_id}`), and status update to `EXECUTING` with `last_fencing_token = T` must be committed to PostgreSQL *before* external HTTP mutation dispatch.
- **No Unconditional Monotonicity Claim:** Monotonicity is an infrastructure-dependent guarantee, not a mathematical certainty under arbitrary crash/failover scenarios. Surviving primary failover without regression requires:
  - `synchronous_commit = remote_apply` (WAL flushed and applied on standby before commit acknowledgment).
  - `synchronous_standby_names = 'FIRST 1 (standby1, standby2)'`.
  - Zero-lag promotion eligibility enforced by Patroni / Raft orchestrator.
- **Forced Failover & 5-Gate Recovery Runbook:**
  In an emergency un-synchronized forced failover:
  1. *Gate 1 (Hard Primary Isolation):* STONITH / hypervisor power cut on old primary; PgBouncer client termination; `default_transaction_read_only = on`; port 5432 security group cut.
  2. *Gate 2 (Worker Quiescence & Egress Cut):* In-flight worker pods terminated via SIGTERM (verified 0 replicas $\le 5$s, 0 Temporal pollers, 0 Redis leases); outbound egress proxy credentials revoked (EgressDropAll 100%, OAuth revoked $\le 2$s). Advancing the database counter does NOT protect non-cooperating external APIs.
  3. *Gate 3 (Re-Seeding & Quorum):* Counter baseline advanced (`current_token + 1000000`) and synchronous standby replication established.
  4. *Gate 4 (Action Reconciliation Sweep):* Automated out-of-band state query for all actions in `EXECUTING`, `MUTATION_APPLIED`, and `INDETERMINATE`.
  5. *Gate 5 (Safe Traffic Restoration):* Health checks green, workers resume, ingress un-frozen (`X-Proofrail-State: OPERATIONAL`).
- **Explicit Fencing-Row Locking Protocol:** Temporal does not reject stale Activity database writes. Ordinary conditional updates on `actions` alone or `UPDATE ... FROM` clauses do not acquire row locks in PostgreSQL. Every protected database mutation executes the explicit 4-step row-locking protocol:
  1. `SELECT current_token FROM execution.fencing_coordination WHERE counter_name = 'action:' || :action_id FOR SHARE;`
  2. Application validates `current_token == :fencing_token`. On mismatch, immediately `ROLLBACK;` and raise `StaleFencingTokenError`.
  3. Execute protected mutation on `execution.actions`.
  4. Validate `ROWCOUNT == 1` and `COMMIT;`.
- **TX1-to-TX2 Race Elimination:** Worker A registers token 10 in TX 1. Worker B registers token 11 in TX 1 before Worker A executes TX 2 (`EXECUTING`). Worker A executes `SELECT ... FOR SHARE`, reads `current_token = 11 != 10`, immediately aborts, and **NEVER dispatches the external mutation**.
- **Lock Ordering & Deadlock Prevention:** Strict canonical lock order (`fencing_coordination` FOR SHARE for mutations, FOR UPDATE for registration $\to$ `actions` FOR UPDATE $\to$ child tables) eliminates cyclical deadlocks. Transient lock errors retry with exponential jitter backoff ($50\text{ms}$ base, max $500\text{ms}$, 3 retries).
- **Downstream Limitation:** Fencing protects internal PROOFRAIL database state and cooperating APIs; it cannot protect external APIs that ignore version tokens. Database fencing cannot cancel an external HTTP request already transmitted over the network. Protection of non-cooperating APIs relies strictly on worker isolation, egress credential cutoff, and out-of-band reconciliation.

### 5.2 Temporal Activity Idempotency & Operation Identity Enforcement
- **Separation of Identities:**
  - `action_id`: Business request lifecycle identifier (UUIDv7).
  - `invocation_id`: Caller attempt nonce / idempotency key. Enforced with database uniqueness per tenant: `UNIQUE (tenant_id, invocation_id)`.
  - `operation_id`: **Authoritative UUIDv7 generated by API Gateway Ingress Handler, persisted in PostgreSQL before workflow dispatch, and enforced with database uniqueness per tenant: `UNIQUE (tenant_id, operation_id)`. Passed downstream as `Idempotency-Key` across all activity retries.**
  - `attempt_number`: Monotonic execution counter (1, 2) strictly for telemetry and logs.
- **Mismatched Payload Enforcement:** If an incoming proposal submits an existing `invocation_id` with a different payload (RFC 8785 canonical hash mismatch), the request is rejected with `HTTP 409 Conflict` (error: `IDEMPOTENCY_PAYLOAD_MISMATCH`, `Retry-After: 0`). No workflow or approval is scheduled.
- **Ambiguous Network Outcome Handling:**
  - Category A targets (native stable key support): Safely retried with the exact same persisted `operation_id`.
  - Category B/C targets (no idempotency keys): Must NOT blind-retry. Activity transitions to `INDETERMINATE` and delegates resolution to Phase 2 out-of-band verification.
- **Read-Before-Write Concurrency:** Read-before-write checks have an inherent TOCTOU race. Where target conditional writes are unavailable, PROOFRAIL relies on post-execution verification and compensating sagas rather than assuming read-before-write is an atomic lock.

### 5.3 Verification State Machine & Quarantined Non-Terminal State
- **`VERIFIED_SUCCESS`:** Ground truth confirmed. Terminal state.
- **`VERIFICATION_FAILED`:** Deterministic mismatch confirmed. Initiates 3-Tier Compensation.
- **`VERIFICATION_TIMED_OUT`:** Inconclusive timeout. **Must NOT trigger automatic compensation.** Action transitions to `MANUAL_INTERVENTION_REQUIRED`.
- **`MANUAL_INTERVENTION_REQUIRED` Nature:** Strictly a **quarantined / suspended (non-terminal)** state. Automated Temporal worker polling loops are halted (`workflow.wait_condition` on operator signal). Ordinary workers are strictly blocked from resuming or mutating the action.
- **Operator Exit Protocol:** Only authenticated human operators (`admin` / `security_lead` via `POST /api/v1/quarantine/{id}/resolve`) can exit quarantine via:
  - `OPERATOR_REVERIFY` $\to$ transitions to `VERIFYING`.
  - `OPERATOR_COMPENSATE` $\to$ transitions to `RECOVERING`.
  - `OPERATOR_RECONCILE_MANUAL` $\to$ transitions to `RECONCILED` (terminal).

### 5.4 Two-Stream Evidence Architecture, Genuinely Destroyable Crypto-Shredding & Pseudonymized Ledger
- **Stream A (Keyed BLAKE3-MAC):** Cryptographic digest keyed with per-tenant HSM key. Formally treated as **pseudonymized personal data** under GDPR Article 4(5) (not anonymous data).
- **Stream B (Sanitized Operational View):** Sanitized JSONB in PostgreSQL. Permanent tables never store unredacted raw bodies.
- **Stream C (Isolated Crypto-Shredded Forensic Vault):**
  - Ephemeral S3 storage with 14-day retention.
  - Each raw capture encrypted under a dedicated named key resource in HashiCorp Vault Transit (`transit/keys/rec-{tenant_id}-{action_id}`) or CloudHSM.
  - **Zero Key Bytes in PostgreSQL:** Plaintext and wrapped keys are NEVER stored in PostgreSQL, eliminating leakage across MVCC dead tuples, WAL archives, replicas, and database backups.
  - On Article 17 erasure, the named key is permanently deleted from Vault (`DELETE /v1/transit/keys/...`) and S3 ciphertext is deleted. Even with full database backups, WAL archives, and S3 snapshots, ciphertext is computationally indecipherable noise.
  - Deletion verified via `GET /api/v1/evidence/{id}/shred-status` (asserts Vault 404, HTTP 410 Gone). Tenant root KEK and unrelated records are preserved.
- **Fail-Closed Redaction:** Sanitization failures quarantine payloads with `{"error": "REDACTION_FAILED_PAYLOAD_QUARANTINED"}`. Sensitive data is never silently passed through.
- **100ms Micro-Batch Committer:** Pending events are staged in `evidence.pending_events` and committed in batches, eliminating tenant hash-chain lock contention.
- **Hourly WORM Anchoring:** Merkle roots signed via HashiCorp Vault Transit / AWS CloudHSM / GCP KMS (Ed25519) with AWS KMS (`ECC_NIST_P256`) fallback, and locked in Amazon S3 Object Lock (Compliance Mode).
- **Compliance Status:** Architecture provides technical controls enabling compliance with GDPR and PCI-DSS data minimization; it does not claim blanket or automatic legal compliance.

### 5.5 Standardized Ingress Duplicate Behavior
- **Active Execution / `PENDING_APPROVAL`:** Returns `HTTP 409 Conflict` with `Retry-After: 5` and `{"error": "ACTION_PENDING_APPROVAL" | "ACTION_IN_FLIGHT"}`. Retries never create duplicate approvals or operations.
- **Mismatched Payload:** Returns `HTTP 409 Conflict` with `Retry-After: 0` and error `IDEMPOTENCY_PAYLOAD_MISMATCH`.
- **Completed Action Replay:** Returns `HTTP 200 OK` with `Idempotency-Replayed: true` and the original execution result.
- **Failed / Rejected Action Replay:** Preserves the original terminal status (`HTTP 403 Forbidden` for policy rejection, `HTTP 502 Bad Gateway` for verification failure) with `Idempotency-Replayed: true`.
- **New Asynchronous Proposal:** Returns `HTTP 202 Accepted` with `Location` header and action details.
- **Failover Ingress Freeze:** Returns `HTTP 503 Service Unavailable` with `X-Proofrail-State: INGRESS_FROZEN` and `Retry-After: 10`.

### 5.6 Performance Estimates as Design Hypotheses
- All throughput numbers (e.g., 300–450 req/sec per 4 vCPU node) are classified as unverified design hypotheses to be empirically tested via reproducible benchmark harnesses during Milestone 3.
