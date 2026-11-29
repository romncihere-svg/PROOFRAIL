# PROOFRAIL — Development Roadmap & Implementation Strategy

## 1. Roadmap Strategy: Vertical Slice First

PROOFRAIL's implementation is structured into phased milestones designed to achieve end-to-end functionality as early as possible. Rather than building horizontal layers in isolation, the project prioritizes a **Complete Vertical Slice in Milestone 1**.

```
M0: Foundation & Contracts ──► M1: Core Vertical Slice ──► M2: Temporal & Approvals
                                                                  │
M4: Enterprise Hardening & UI ◄── M3: Sagas, Chaos & Benchmarks ──┘
```

---

## 2. Milestone Specifications

### Milestone 0: Foundation & Architecture Setup (M0)
- **Objective:** Establish the modular monolith repository structure, Docker Compose development environment, linting/typing standards, database schemas, and migration framework.
- **Components:**
  - `proofrail.core`: Configuration (`pydantic-settings`), database engine setup (`asyncpg`, `SQLAlchemy 2.0`).
  - Database schema migrations via Alembic (including `fencing_coordination`, `ephemeral_vault_keys`, `quarantined_entities`, and `pending_events`).
  - Docker Compose topology (PostgreSQL 16, Redis 7.2, Temporal Server, Jaeger).
  - CI pipeline configuration with `ruff`, `mypy --strict`, and `import-linter`.
- **Deliverables:**
  - Clean local repository runnable via `docker compose up`.
  - Passing baseline test verifying database migrations, fencing coordination counter, and Redis connectivity.
- **Acceptance Criteria:**
  - Database schemas (`identity`, `policy`, `execution`, `approval`, `verification`, `recovery`, `evidence`) provision cleanly.
  - Architecture linter asserts zero circular dependencies between domain packages.

---

### Milestone 1: The Core Vertical Slice (M1) — Proof of Concept
- **Objective:** Build a complete, functional end-to-end slice proving PROOFRAIL's core axiom: an action is proposed, policy evaluated, idempotency locked, executed against an external target, independently verified out-of-band, and recorded into a cryptographic hash chain.
- **Components:**
  - `proofrail.api`: Ingress endpoint `POST /api/v1/actions/propose` with `invocation_id` and authoritative UUIDv7 `operation_id` generation.
  - `proofrail.idempotency`: BLAKE3 canonical semantic hashing (RFC 8785), Redis fast-locking with lease heartbeats, and PostgreSQL sequence fencing.
  - `proofrail.policy`: In-process CEL evaluator for basic attribute rules.
  - `proofrail.execution`: Mock Stripe Adapter executing simulated refunds with stable `operation_id`.
  - `proofrail.verification`: Independent direct query probe asserting state change.
  - `proofrail.evidence`: Sequential BLAKE3-MAC hash chaining and receipts (`GET /api/v1/evidence/{id}/receipt`).
- **Dependencies:** M0.
- **Deliverables:**
  - Working CLI/curl script executing a verified action end-to-end.
- **Acceptance Criteria (Reconciled):**
  - Submitting an identical proposal while execution is in-flight or pending approval returns `HTTP 409 Conflict` (with `Retry-After: 5`).
  - Submitting an identical proposal after execution is complete returns `HTTP 200 OK` (with `Idempotency-Replayed: true` and the original execution result).
  - Submitting an identical proposal after rejection returns `HTTP 403 Forbidden` (with `Idempotency-Replayed: true`).
  - Submitting an identical `invocation_id` with a modified payload returns `HTTP 409 Conflict` (`IDEMPOTENCY_PAYLOAD_MISMATCH`) without scheduling workflows or creating approvals.
  - Retries never create duplicate approval requests or external mutations.
  - Ingress freeze during database failover / re-seeding returns `HTTP 503 Service Unavailable` with `X-Proofrail-State: INGRESS_FROZEN`.
  - If mock target returns HTTP 200, but read query reveals unchanged state, action transitions to `VERIFICATION_FAILED` and no verified receipt is emitted.
- **Automated Tests:** Unit tests for BLAKE3-MAC chaining; integration tests for concurrent idempotency; end-to-end slice test.

---

### Milestone 2: Durable Orchestration & Human-in-the-Loop (M2)
- **Objective:** Integrate Temporal workflow orchestration to provide crash-resilient execution, durable long-running human approval gates, and asynchronous polling verification.
- **Components:**
  - `proofrail.orchestration`: `ActionExecutionWorkflow`, activities with stable `operation_id` propagation and non-retryable error handling.
  - `proofrail.approval`: Human approval signal handlers, timeout timers, and notification dispatchers.
  - `proofrail.verification`: Polling backoff strategy with exponential backoff and jitter.
- **Dependencies:** M1.
- **Deliverables:**
  - Temporal worker pool executing workflows.
  - Interactive approval endpoint `POST /api/v1/approvals/{id}/decision`.
- **Acceptance Criteria:**
  - Action requiring approval suspends in Temporal; survives killing and restarting worker pod; resumes instantly when approval signal is received.
  - Approvals unreviewed after deadline automatically expire cleanly.
- **Automated Tests:** Temporal workflow environment tests; determinism replay tests against recorded event histories.

---

### Milestone 3: Sagas, The Fault-Injection Lab & Empirical Benchmarks (M3)
- **Objective:** Implement the 3-Tier Compensation Safety Taxonomy, build the comprehensive chaos/fault-injection test suite, and run the reproducible empirical performance benchmark harness.
- **Components:**
  - `proofrail.recovery`: 3-Tier Compensation engine (`SAFE_CLEANUP`, `GATED_COMPENSATION`, `QUARANTINE_AND_ISOLATE`).
  - `proofrail-mock-target`: Configurable mock server with programmable network drops, latency spikes, and phantom successes.
  - Benchmark test harness executing locust/k6 reproducible load profiles against AWS hardware baselines.
- **Dependencies:** M2.
- **Deliverables:**
  - Automated reconciliation engine executing safe inverse operations or quarantining state.
  - Quarantine management API implementing `OPERATOR_REVERIFY`, `OPERATOR_COMPENSATE`, and `OPERATOR_RECONCILE_MANUAL`.
  - Empirical benchmark report testing Hypotheses H-1 through H-4 on AWS `c6i.xlarge` and Aurora Serverless v2.
  - Chaos test suite validating resilience against distributed failures.
- **Acceptance Criteria:**
  - Simulated phantom success (HTTP 200 + unchanged state) is 100% detected by verification and triggers quarantine.
  - Simulated verification timeout transitions to `VERIFICATION_TIMED_OUT` $\to$ `MANUAL_INTERVENTION_REQUIRED` and does **NOT** trigger automatic compensation.
  - Simulated socket drop mid-mutation transitions to `INDETERMINATE` and triggers out-of-band state check without blind retries.
  - Empirical performance metrics measured and documented, replacing design hypotheses.

---

### Milestone 4: Enterprise Hardening, MCP Server & Operator Dashboard (M4)
- **Objective:** Complete the platform ecosystem with native Model Context Protocol (MCP) server support, React operator dashboard, signed Merkle roots on S3 WORM storage, and full OpenTelemetry production export.
- **Components:**
  - `proofrail.mcp`: Model Context Protocol server with safe intermediate suspension for approvals.
  - `proofrail.evidence.merkle`: 100ms micro-batch committer, hourly Merkle tree builder, and supported Ed25519 signer (Vault Transit / CloudHSM / GCP KMS, or AWS KMS ECC_NIST_P256 fallback).
  - `proofrail-dashboard`: React 18 / TypeScript / Tailwind operator web application with quarantine management view.
  - `proofrail.observability`: Full OTel exporter to Prometheus, Grafana, and Jaeger.
- **Dependencies:** M3.
- **Deliverables:**
  - Production-ready MCP server connecting Claude Desktop directly to PROOFRAIL.
  - Interactive web dashboard for action monitoring, approvals, evidence inspection, and quarantine resolution.
  - Offline verification CLI tool: `proofrail-verify`.
- **Acceptance Criteria:**
  - Claude Desktop calls an enterprise tool through PROOFRAIL MCP; tool suspends for approval in dashboard; operator approves; Claude receives verified outcome out-of-band.
  - `proofrail-verify` flags any bit-level tampering in historical database records.
