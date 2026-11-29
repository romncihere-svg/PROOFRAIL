# PROOFRAIL — Engineering Requirements & Skill Traceability Matrix

## 1. System Mission & Core Tenets

PROOFRAIL is an AI Action Verification, Safety, and Recovery Infrastructure platform. It mediates interactions between autonomous AI agents (LLM reasoning loops, autonomous planners, multi-agent swarms) and enterprise systems of record (financial ledgers, cloud infrastructure, CRMs, databases, and operational APIs).

### The Foundational Axiom
> **"An AI agent's statement that an action succeeded is not proof that the external action succeeded."**

Autonomous AI systems are non-deterministic, probabilistic, and vulnerable to hallucinations, dropped tool connections, and phantom execution reports. When an agent emits a tool response stating *"I have successfully refunded $1,200 to customer account 4829,"* standard infrastructure blindly trusts this claim. PROOFRAIL rejects this trust assumption, providing an out-of-band, deterministic, cryptographically verifiable control plane that independently executes, monitors, verifies, and recovers external operations.

### Non-Negotiable Engineering Principles
1. **Zero-Trust Execution:** Agents propose actions; they never hold direct credentials to mutate production systems.
2. **Deterministic Independent Verification:** Every mutation is verified out-of-band by querying ground-truth state in the target system.
3. **No Unwarranted Exactly-Once Claims:** Distributed systems cannot guarantee end-to-end exactly-once mutations unless both the transport and the downstream target implement strict distributed transaction protocols (e.g., 2PC/XA). PROOFRAIL guarantees **At-Least-Once Delivery with Strictly Idempotent Semantics, Authoritative Fencing, Out-of-Band Reconciliation, and Compensating Sagas**.
4. **Tamper-Evident Non-Repudiation:** Every action proposal, policy decision, approval signature, and verification result is anchored in an immutable cryptographic hash chain and signed Merkle root in WORM storage.
5. **Human-in-the-Loop as a First-Class Citizen:** Long-running human approvals are durable, asynchronous, and resilient to arbitrary system reboots or maintenance windows.
6. **Graceful Degradation & Quarantine:** Incomplete, failed, or ambiguous mutations trigger safe recovery workflows governed by the 3-Tier Compensation Safety Taxonomy, defaulting high-impact stateful resources to quarantine and on-call alerting.

---

## 2. Functional Requirements (FR)

### FR-01: API Ingress & Agent Identity
- **FR-01.1:** Provide an authenticated REST/JSON API for action proposals, status checks, approvals, and evidence retrieval.
- **FR-01.2:** Provide a Model Context Protocol (MCP) server interface (over stdio and SSE/HTTP) to expose managed tools directly to MCP-compliant hosts with safe intermediate suspension on human approval.
- **FR-01.3:** Authenticate incoming agent calls using scoped API keys with SHA-256 hash storage.
- **FR-01.4:** Enforce multi-tenant isolation via PostgreSQL Row-Level Security (RLS) bound to session variables.

### FR-02: Action Proposal & Identity Separation
- **FR-02.1:** Accept structured action proposals containing: `action_type`, `target_system`, `invocation_id`, `payload`, `expected_outcome`, `idempotency_key`, `correlation_id`, and `timeout_seconds`.
- **FR-02.2:** Separate four core identities: `action_id` (business lifecycle UUIDv7), `invocation_id` (caller attempt nonce/token), `operation_id` (authoritative UUIDv7 generated at API Gateway Ingress, persisted in PostgreSQL, passed downstream as stable `Idempotency-Key` across activity retries), and `attempt_number` (telemetry counter).
- **FR-02.3:** Calculate canonical payload digests using RFC 8785 JSON Canonicalization Scheme (JCS).

### FR-03: Policy Decision & Risk Scoring
- **FR-03.1:** Evaluate proposals against declarative Common Expression Language (CEL) policy rules.
- **FR-03.2:** Produce deterministic policy decisions: `ALLOW`, `DENY`, or `REQUIRE_HUMAN_APPROVAL`.
- **FR-03.3:** Calculate composite risk scores based on target system criticality, mutation destructiveness, parameter boundaries, and agent trust history.

### FR-04: Human-in-the-Loop (HITL) Approvals
- **FR-04.1:** Suspend action execution indefinitely awaiting human authorization via Temporal durable timers and signals.
- **FR-04.2:** Dispatch approval notifications via webhooks, Slack/Teams adapters, and the operator dashboard.
- **FR-04.3:** Enforce multi-party authorization (e.g., 2-of-3 approvers) and Role-Based Access Control (RBAC) for high-risk actions.
- **FR-04.4:** Record cryptographically signed approval decisions.

### FR-05: Idempotency & Fencing Token Durability
- **FR-05.1:** Disentangle client invocation nonces from semantic payload hashes. Enforce database uniqueness constraints `UNIQUE (tenant_id, invocation_id)` and `UNIQUE (tenant_id, operation_id)`.
- **FR-05.2:** Reconcile duplicate request responses: active executions or actions in `PENDING_APPROVAL` return `HTTP 409 Conflict` (with `Retry-After: 5`); completed executions replay original terminal responses with `Idempotency-Replayed: true`. Retries never create duplicate approval requests or duplicate external mutations. Submitting an existing `invocation_id` with a different payload returns `HTTP 409 Conflict` (`IDEMPOTENCY_PAYLOAD_MISMATCH`).
- **FR-05.3:** Acquire and register authoritative two-tier fencing tokens in PostgreSQL `execution.fencing_coordination` (`global_action_fencing` + `action:{action_id}`) requiring synchronous primary-replica replication (`synchronous_commit = remote_apply`, `synchronous_standby_names = 'FIRST 1 (standby1, standby2)'`) with zero-lag promotion rules. Sequences are removed from production fencing. In an emergency forced failover, execute the 5-gate recovery runbook (hard primary isolation, worker drain $\le 5$s & egress cut, +1M counter re-seed & sync quorum, reconciliation sweep, safe un-freeze).
- **FR-05.4:** Enforce the explicit fencing-row locking protocol (`SELECT ... FOR SHARE` on `action:{action_id}`, application token comparison, protected update, rowcount assert `ROWCOUNT == 1`) on TX 2 (`EXECUTING`) and all protected state transitions. Eliminates the TX1-to-TX2 race and deadlocks. Database fencing protects database state only; it cannot cancel external requests sent to non-cooperating APIs.

### FR-06: Durable Execution Engine & Activity Idempotency
- **FR-06.1:** Orchestrate execution lifecycles using Temporal workflows.
- **FR-06.2:** Propagate stable `operation_id` across activity retries for Category A downstream targets.
- **FR-06.3:** If a network connection drops mid-mutation on targets lacking idempotency keys, transition to `INDETERMINATE` without blind retries, dispatching out-of-band state discovery.

### FR-07: Independent Verification & Timeout Separation
- **FR-07.1:** Execute out-of-band read queries against the target system of record to verify state mutations.
- **FR-07.2:** Differentiate between deterministic state mismatch (`VERIFICATION_FAILED`) and polling window expiration (`VERIFICATION_TIMED_OUT`).
- **FR-07.3:** Strict Invariant: Verification timeouts must **NEVER** automatically trigger compensating transactions; they transition strictly to `MANUAL_INTERVENTION_REQUIRED`.
- **FR-07.4:** Define `MANUAL_INTERVENTION_REQUIRED` strictly as a **quarantined / suspended (non-terminal)** state. Automated Temporal worker polling loops are halted; ordinary workers are prohibited from resuming or mutating the action. Authorized quarantine exit transitions are restricted to authenticated human operators (`admin`/`security_lead` via `OPERATOR_REVERIFY`, `OPERATOR_COMPENSATE`, `OPERATOR_RECONCILE_MANUAL`).

### FR-08: Reconciliation & 3-Tier Compensation Safety
- **FR-08.1:** Classify compensations into `SAFE_CLEANUP`, `GATED_COMPENSATION`, and `QUARANTINE_AND_ISOLATE`.
- **FR-08.2:** Prohibit automatic destructive deletion of stateful cloud or database resources, defaulting to quarantine and human incident escalation.

### FR-09: Tamper-Evident Evidence & Privacy Architecture
- **FR-09.1:** Maintain a Two-Stream Evidence Architecture: Keyed BLAKE3-MAC for immutable non-repudiation and sanitized operational views in PostgreSQL JSONB. Keyed digests represent pseudonymized personal data under GDPR Article 4(5), not anonymous data.
- **FR-09.2:** Enforce fail-closed sanitization: malformed payloads quarantine with `{"error": "REDACTION_FAILED_PAYLOAD_QUARANTINED"}` and never leak unredacted data into JSONB.
- **FR-09.3:** Enable technical compliance with GDPR Article 17 Right to Erasure via Crypto-Shredding of ephemeral forensic vault keys (14-day retention in S3). Permanent tables never store unredacted raw bodies. No blanket or automatic regulatory compliance is claimed.
- **FR-09.4:** Sequence events using 100ms micro-batch committers to eliminate tenant database lock bottlenecks.
- **FR-09.5:** Anchor hourly Merkle roots signed via supported Ed25519 signing providers (HashiCorp Vault Transit, AWS CloudHSM via PKCS#11, GCP Cloud KMS) or AWS KMS (`ECC_NIST_P256`) fallback, locked to Amazon S3 Object Lock in COMPLIANCE Mode.

---

## 3. Non-Functional Requirements & Empirical Hypotheses

> [!NOTE]
> All performance figures below represent **design hypotheses** under specified hardware profiles. They are not measured production claims and must be empirically validated via reproducible benchmark harnesses during Milestone 3.

| ID | Category | Specification (Design Hypothesis) | Target Measurement Metric |
| :--- | :--- | :--- | :--- |
| **NFR-01** | **Ingress Latency** | Synchronous gateway overhead for schema validation and policy evaluation. | Hypothesis: $P_{95} \le 35\text{ms}$, $P_{99} \le 65\text{ms}$ on dedicated 4 vCPU compute |
| **NFR-02** | **Availability** | Ingress API gateway availability. | $99.95\%$ uptime (excluding downstream external outages) |
| **NFR-03** | **Durability** | Zero loss of accepted action proposals once HTTP 202 Accepted is returned. | 100% state persistence via PostgreSQL WAL and Temporal History |
| **NFR-04** | **Throughput (Single-Node)** | Full durable transaction path (FastAPI + Redis + PostgreSQL + Temporal). | Hypothesis: 300 – 450 req/sec per 4 vCPU node (`c6i.xlarge` with Aurora Serverless v2) |
| **NFR-05** | **Tenant Isolation** | Strict isolation of operational state, cryptographic chains, and credentials. | Zero cross-tenant data leakage; verified by automated penetration tests and PostgreSQL RLS |
| **NFR-06** | **Tamper Evidence** | Any modification of historical ledger rows must be detectable by offline verification tools. | 100% detection of bit-level tampering in audit records |
| **NFR-07** | **Maintainability** | Clean modular architecture executable and maintainable by a single platform engineer. | Architecture linter verified; test suite executable locally in under 3 minutes |

---

## 4. International AI Systems / Platform Engineer Traceability Matrix

| Capability Area | Industry & Employer Expectations | PROOFRAIL Architectural Component | Concrete Implementation Evidence | Validation Tests & Benchmarks |
| :--- | :--- | :--- | :--- | :--- |
| **Distributed Systems & Durable Execution** | Understanding failure domains, network partitions, stateful vs. stateless workers, and avoiding execution loss. | Temporal Workflow Orchestrator (`proofrail.orchestration`), Activity Sandboxes, Signal-driven HITL. | Workflow definitions with deterministic replay safety; isolation of side effects into activities with stable `operation_id` propagation and non-retryable error handling. | Chaos tests killing worker processes mid-execution; asserting zero dropped actions and clean resumption from event history. |
| **Idempotency & Concurrency Safety** | Deep knowledge of distributed race conditions, duplicate suppression, double-spending prevention, and locking hierarchies. | Two-Tier Idempotency Engine (`proofrail.idempotency`), Redis atomic fast-locks, PostgreSQL transactional fencing counter, RFC 8785 canonicalization. | Disentangled client invocation nonces; monotonic fencing tokens from PostgreSQL `execution.fencing_coordination`; heartbeated Redis lease renewals; conditional SQL updates. | Concurrent request blasting (100 parallel identical requests via `pytest-asyncio` / `locust`); verifying exactly one external mutation occurs. |
| **AI Safety & Agent Control Planes** | Moving beyond prompt engineering to operational security: tool permission boundaries, sandboxed execution, and human oversight. | Policy Engine (`proofrail.policy`), Model Context Protocol server (`proofrail.mcp`), Risk Scoring Engine. | Common Expression Language (CEL) policy rules; dynamic MCP tool exposition with intermediate suspension tokens; asynchronous approval signal gates. | Penetration test suite: prompt-injected agent attempting out-of-scope tool invocation; verifying deterministic policy rejection before target contact. |
| **Data Integrity & Cryptographic Auditing** | Building tamper-evident audit trails for high-compliance sectors (finance, healthcare, defense, EU AI Act). | Two-Stream Cryptographic Evidence Ledger (`proofrail.evidence`), BLAKE3-MAC Keyed Hashing, Merkle Tree Root Anchoring on S3 WORM. | Database triggers + S3 Object Lock Compliance Mode; Ed25519 HSM digital signatures; `proofrail-verify` offline CLI verification tool; fail-closed sanitization. | Tamper-injection test: direct SQL update altering a historical payload; running `proofrail-verify` and asserting immediate chain breakage detection. |
| **Resilience & Distributed Recovery** | Designing for inevitable partial failures, external API timeouts, and inconsistent states across heterogeneous systems. | Two-Phase Verification Engine (`proofrail.verification`) & Reconciliation Engine (`proofrail.recovery`). | Deterministic state assertion predicates; out-of-band read adapters; 3-Tier Compensation Safety Taxonomy (`SAFE_CLEANUP`, `GATED_COMPENSATION`, `QUARANTINE_AND_ISOLATE`); strict timeout quarantine. | Mock server simulating HTTP 200 followed by asynchronous database rollback in target; proving PROOFRAIL detects discrepancy and initiates recovery without auto-rollback on timeout. |
| **Cloud-Native Observability & Reliability** | Production tracing, metrics, alerting, distributed context propagation (W3C TraceContext), and capacity planning. | OpenTelemetry Tracing (`proofrail.observability`), Prometheus Metrics Exporter, Structured JSON Logging with correlation IDs. | OTel instrumentation across FastAPI, Temporal clients/workers, and HTTP client adapters; Grafana dashboard definitions; SLI/SLO alerts. | Trace continuity verification: validating uninterrupted trace propagation from agent request $\to$ gateway $\to$ workflow $\to$ external API $\to$ verification probe. |
