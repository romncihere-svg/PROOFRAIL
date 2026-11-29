# ADR 0002: Orchestration Engine — Temporal vs. Custom DB State Machines vs. Celery

## Status
Accepted

## Context
PROOFRAIL manages complex, asynchronous, and long-running lifecycles:
1. An AI agent proposes an action.
2. A policy triggers a mandatory human approval requirement that may take hours or days to resolve.
3. Execution must interface with flaky, rate-limited, or slow external third-party APIs.
4. Independent verification may require progressive polling backoff over minutes or hours (waiting for eventual consistency in external systems).
5. Unrecoverable failures or partial executions require multi-step compensating actions (reconciliation).

Evaluating options:
1. **Ad-hoc DB State Machine + Polling (e.g., PostgreSQL cron / Celery):** Requires manually persisting state transitions, designing complex retry/backoff timers, handling race conditions, managing distributed locks, and building custom resume-after-crash logic. High probability of state machine bugs and edge-case execution loss.
2. **Celery / BullMQ:** Excellent for fire-and-forget task queues, but lacks durable workflow semantics, event-driven pause/resume for human approvals, deterministic replay, and built-in child workflow orchestration.
3. **Temporal (or Cadence):** Provides code-as-configuration durable execution. Workflow state is persisted as an append-only event history. Transient failures, crashes, worker restarts, and network partitions are handled transparently with automatic replay. Native support for timers (up to months), signals (for human approvals), and queries.

## Decision
Adopt **Temporal** as the core workflow orchestration engine for PROOFRAIL action execution, human-in-the-loop gates, verification polling, and recovery loops.
- The Python SDK (`temporalio`) will be used to define deterministic workflows and asynchronous activities.
- Fast, short-lived mutations (e.g., synchronous read queries, simple non-blocking policy checks) will run directly inside FastAPI.
- All mutating external actions, human approvals, polling verifications, and compensation routines will be implemented as Temporal Workflows.

## Operational Cost & Topology
- **Self-Hosted Development:** A standard single-container or compose deployment of Temporal Server (backed by PostgreSQL or SQLite) runs locally with negligible resource footprint (~100-200MB RAM).
- **Production Topology:** Managed Temporal Cloud or self-hosted Temporal cluster on Kubernetes backed by the primary PostgreSQL cluster or separate RDS/Aurora.
- **Worker Separation:** PROOFRAIL worker processes run as standard Python containers executing `temporalio.worker.Worker`, listening on dedicated task queues (`execution-queue`, `verification-queue`, `recovery-queue`).

## Consequences

### Positive
- **Guaranteed Completion:** Workflows survive process crashes, server reboots, and network outages without state corruption.
- **Trivial Human-in-the-Loop:** Approvals are implemented as native `workflow.wait_condition(lambda: self.approval_received)` or workflow signals, eliminating custom database polling queues.
- **Deterministic Replay & Debuggability:** Full execution history of every step, input, output, and failure is durably recorded in Temporal's event history for auditability.
- **Built-in Retries & Backoff:** Configurable exponential backoff, jitter, and non-retryable error classifications directly on external activity invocations.

### Negative / Trade-offs
- **Operational Dependency:** Introducing Temporal introduces a backend component (Temporal Server + UI) that must be deployed, monitored, and maintained.
- **Workflow Determinism Constraints:** Workflow code must be strictly deterministic (no direct system clock access, no direct network calls, no unseeded randomness inside workflow definitions; all side effects must be wrapped in Temporal Activities).
- **Learning Curve:** Developers must understand the activity/workflow mental model and event-sourcing replay mechanics.

