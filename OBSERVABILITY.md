# PROOFRAIL — Observability, Monitoring & Telemetry Architecture

## 1. Observability Strategy & Pillars

PROOFRAIL is a critical-path execution proxy. A single silent failure or unobserved latency spike could stall agent workflows or cause unmonitored discrepancies in production systems. The platform implements full observability across the three canonical pillars:
1. **Distributed Tracing (OpenTelemetry):** End-to-end W3C TraceContext propagation across HTTP ingress, Temporal workflows, asynchronous worker activities, and external HTTP clients.
2. **Metrics (Prometheus & OpenTelemetry):** High-resolution time-series metrics capturing throughput, error rates, latencies, approval queues, and verification mismatch ratios.
3. **Structured Logging (JSON):** Standardized, contextual JSON logs carrying correlation IDs, tenant IDs, agent IDs, and trace IDs, with automated PII redaction.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                       DISTRIBUTED TRACE PROPAGATION                         │
│                                                                             │
│  [Agent Request]                                                            │
│     │ (traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01)│
│     ▼                                                                       │
│  [FastAPI Ingress Gateway]  ── Span: "http.receive /actions/propose"       │
│     │                                                                       │
│     ▼ (temporalio.tracing header injection)                                │
│  [Temporal ActionExecutionWorkflow] ── Span: "workflow.ActionExecution"    │
│     │                                                                       │
│     ├── Activity: [ActionExecutionActivity] ── Span: "external.mutate"      │
│     │     │ (W3C header injection + Fencing Token)                         │
│     │     ▼                                                                 │
│     │   [External Target API (Stripe)]                                      │
│     │                                                                       │
│     └── Activity: [IndependentVerificationActivity] ── Span: "verif.probe"  │
│           │ (W3C header injection)                                         │
│           ▼                                                                 │
│         [External Target Query API]                                         │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Distributed Tracing Specification (OpenTelemetry)

### 2.1 Trace Context Propagation Standards
- **Standard:** W3C Trace Context specification (`traceparent` and `tracestate` HTTP headers).
- **Temporal Tracing Interceptor:** Utilizes `temporalio.contrib.opentelemetry.TracingInterceptor` across process boundaries.
- **Trace Sampling Strategy:**
  - `development` & `staging`: 100% trace sampling.
  - `production`: Adaptive head-based sampling (10% of standard verified actions) + 100% tail-based sampling for all failed actions, policy denials, or verification mismatches.

### 2.2 Standard Span Attributes

| Span Attribute | Type | Description | Example |
| :--- | :--- | :--- | :--- |
| `proofrail.tenant_id` | `string` | Unique tenant identifier | `d19b4...` |
| `proofrail.agent_id` | `string` | Initiating AI agent identity | `agent_billing_v2` |
| `proofrail.action_id` | `string` | Unique action proposal UUID | `7b82c16a...` |
| `proofrail.fencing_token` | `int` | Monotonic token from PostgreSQL | `42` |
| `proofrail.action_type` | `string` | Domain operation requested | `stripe.charges.refund` |
| `proofrail.target_system` | `string` | Target service adapter | `stripe` |
| `proofrail.risk_score` | `float` | Computed continuous risk | `0.85` |
| `proofrail.verification_mode` | `string` | Applied verification strategy | `DIRECT_QUERY` |
| `proofrail.verification_outcome`| `string`| Ground-truth evaluation result | `MATCHED` or `MISMATCH` |

---

## 3. Prometheus Metrics Architecture

### 3.1 Core Platform Metrics

#### Ingress & Gateway Metrics
- `proofrail_http_requests_total{method, endpoint, status_code, tenant_id}`: Total HTTP requests.
- `proofrail_http_request_duration_seconds{endpoint, method}`: Histogram ($P_{50}, P_{90}, P_{99}$) of ingress latency.
- `proofrail_idempotency_hits_total{tenant_id, tier}`: Count of deduplicated requests caught by Tier-1 (Redis) or Tier-2 (PostgreSQL).

#### Execution, Fencing & Verification Metrics
- `proofrail_fencing_token_current`: Current maximum fencing counter value.
- `proofrail_actions_executed_total{target_system, status_code}`: Outbound external mutation count.
- `proofrail_verification_probes_total{target_system, outcome}`: Counter of verification probes (`MATCHED`, `MISMATCH`, `TIMEOUT`).
- `proofrail_phantom_successes_detected_total{target_system}`: Count of instances where external API returned HTTP 200 but independent verification revealed zero state change.

#### Recovery & Ledger Metrics
- `proofrail_reconciliations_total{target_system, compensation_classification, recovery_status}`: Compensations partitioned by tier (`SAFE_CLEANUP`, `GATED_COMPENSATION`, `QUARANTINE_AND_ISOLATE`).
- `proofrail_pending_events_queue_depth{tenant_id}`: Number of events staged awaiting 100ms micro-batch committer.
- `proofrail_evidence_blocks_total{tenant_id}`: Sealed cryptographic evidence records.
- `proofrail_merkle_anchors_total{tenant_id}`: Merkle roots signed and committed to S3 Object Lock.

---

## 4. Structured JSON Logging & PII Redaction

All logs are emitted in ECS-compliant structured JSON. Before emission, logs pass through a deterministic redactor:
- Credit cards masked to first 6 / last 4 digits.
- Passwords, API keys, and Bearer tokens replaced with `[REDACTED_SECRET]`.
- Social Security Numbers (SSN) tokenized.
