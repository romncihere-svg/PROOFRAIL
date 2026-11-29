# PROOFRAIL Milestone M2: Transactional Execution Control

## 1. Executive Summary & Core Principle

PROOFRAIL sits between autonomous AI agents and critical external execution targets (APIs, databases, infrastructure providers, and payment gateways).

Its foundational architectural invariant is:

> **An AI agent claiming an action is complete does not prove that the external action happened.**

Milestone M2 establishes transactional control over the action lifecycle prior to, during, and immediately following external dispatch. It ensures that execution intent is durably recorded in PostgreSQL, protected against concurrent duplication, fenced against stale worker nodes, decoupled via an outbox pattern, and shielded against unsafe automated retries when external outcomes are ambiguous.

---

## 2. Execution Record Schema & Durable State Machine

### 2.1 State Domain

Execution records (`execution.actions`) transition through an authoritative state machine:

| State | Category | Description |
|---|---|---|
| `PROPOSED` | Ingress | Action received, validated, and persisted; awaiting authorization. |
| `AUTHORIZED` | Authorized | Action cleared by policy, cryptographic assertion, or operator approval. |
| `QUEUED` | Dispatch | Enqueued for worker pickup and eligible for dispatch intent leasing. |
| `DISPATCHING` | Active Lease | Worker holds exclusive lease and active monotonic fencing token. |
| `DISPATCHED` | Egress | Request transmitted to external target; awaiting confirmation or verification. |
| `AWAITING_VERIFICATION` | Probing | Awaiting asynchronous verification probe or cryptographic proof. |
| `SUCCEEDED` | Terminal | External action verified to have completed successfully. |
| `FAILED` | Terminal | External action confirmed to have failed or rejected before side effects. |
| `UNKNOWN` | Quarantined | Ambiguous outcome (timeout, socket drop); automatic retries prohibited. |
| `CANCELLED` | Terminal | Action aborted by policy, user intervention, or supervisor before dispatch. |
| `EXPIRED` | Terminal | Action execution window elapsed before completion or dispatch. |

### 2.2 Allowed State Transition Matrix

```
                      +------------+
                      |  PROPOSED  |
                      +------------+
                       /     |    \
                      /      |     \
         +------------+      |      +-----------+
         | CANCELLED  |      |      |  EXPIRED  |
         +------------+      |      +-----------+
           ^   ^   ^         v          ^   ^
           |   |   |   +------------+   |   |
           |   |   +---| AUTHORIZED |---+   |
           |   |       +------------+       |
           |   |         /        \         |
           |   |        /          \        |
           |   |       v            \       |
           |   |  +------------+     \      |
           |   +--|   QUEUED   |      \     |
           |      +------------+       \    |
           |         ^    |             \   |
           |   (release)  v              |  |
           |      +-------------+        |  |
           +------| DISPATCHING |--------+--+
                  +-------------+
                   /     |     \
                  /      |      \
                 v       |       v
           +--------+    |    +---------+
           | FAILED |<---+    | UNKNOWN | (Quarantined)
           +--------+         +---------+
             ^    ^             /      \
             |     \   (reconcile)    (reconcile)
             |      \         /          \
             |       v       v            v
             |     +-----------+     +-----------+
             +-----| DISPATCHED|---->| SUCCEEDED |
                   +-----------+     +-----------+
                         |                 ^
                         v                 |
              +-----------------------+    |
              | AWAITING_VERIFICATION |----+
              +-----------------------+
```

### 2.3 Transition Enforcement & Endpoint Restriction

Transitions are enforced directly within PostgreSQL via the `BEFORE INSERT OR UPDATE OF status` trigger `trg_enforce_action_state_transitions` calling `execution.enforce_action_state_transition()`:
- Prohibits illegal transitions with `ERRCODE = 'check_violation'`.
- Enforces terminal state immutability: rows in `SUCCEEDED`, `FAILED`, `CANCELLED`, or `EXPIRED` cannot be updated to any new status.
- Automatically maintains timestamps: sets `completed_at` on terminal transition, `dispatched_at` on dispatch, and `updated_at`.

**Endpoint Restriction:**
- The generic transition endpoint (`POST /api/v1/executions/{action_id}/transitions`) strictly permits cancellation only (`target_status = 'CANCELLED'`). Callers must hold `Permission.ACTIONS_CANCEL`.
- Ordinary callers cannot forge execution outcomes or advance operational states (`AUTHORIZED`, `QUEUED`, `DISPATCHING`, `DISPATCHED`, `AWAITING_VERIFICATION`, `SUCCEEDED`, `FAILED`, `UNKNOWN`). Attempts are rejected with HTTP 409 Conflict (`INVALID_STATE_TRANSITION`).
- Cancellation is permitted only when an action is in a cancellable state (`PROPOSED`, `AUTHORIZED`, `QUEUED`). Actions in active dispatch (`DISPATCHING`) or terminal states cannot be cancelled via this endpoint.
- Worker-controlled operational state transitions remain confined to trusted service methods (`lease/acquire`, `lease/renew`, `lease/release`, `dispatch/outcome`) requiring authenticated worker identity, current lease, and fencing tokens.

---

## 3. Durable PostgreSQL Idempotency & Conflict Detection

### 3.1 Tenant-Scoped Uniqueness

Idempotency is enforced by the unique constraint `uq_tenant_idempotency` (`tenant_id`, `idempotency_key`) on `execution.actions`. Redis is never used as an authoritative source of truth for idempotency; PostgreSQL provides durable ACID consistency.

### 3.2 Canonical Request Fingerprinting

Every submission computes a canonical SHA-256 fingerprint:
$$\text{Fingerprint} = \text{SHA-256}(\text{Canonicalize}(\text{action\_type}, \text{target\_system}, \text{environment\_id}, \text{payload}, \text{expected\_outcome}))$$

Canonicalization guarantees determinism across all platforms:
- Dictionary keys sorted alphabetically at every nesting level.
- Compact JSON formatting (zero redundant whitespace: `separators=(',', ':')`).
- UUID values normalized to lowercase canonical string representations.

### 3.3 Replay vs. Conflict Behavior

When a submission matches an existing `(tenant_id, idempotency_key)`:
1. **Identical Payload Match:** If `existing.request_fingerprint == incoming_fingerprint`, the server returns HTTP 200 OK with the existing execution record and `is_replay: true`.
2. **Payload Mismatch:** If `existing.request_fingerprint != incoming_fingerprint`, the server rejects the request with **HTTP 409 Conflict** (`code: "IDEMPOTENCY_CONFLICT"`).
3. **Concurrent Race Condition:** Concurrent identical requests are serialized by PostgreSQL unique index. The winning transaction inserts the record; concurrent transactions catch the constraint violation, re-query the winner, and return an idempotent replay safely.

---

## 4. Worker Leases & Monotonic Fencing Coordination

### 4.1 Exclusive Lease Acquisition

When a worker claims an action for dispatch (`POST /api/v1/executions/{id}/lease/acquire`):
1. Acquires a pessimistic row lock: `SELECT ... FROM execution.actions WHERE id = :id FOR UPDATE`.
2. Evaluates eligibility: status must be `AUTHORIZED`, `QUEUED`, or `DISPATCHING` with an expired lease.
3. If actively leased by another worker (`lease_expires_at > clock_timestamp()`), returns **HTTP 409 Conflict** (`LEASE_CONFLICT`).
4. Monotonically increments the per-action fencing counter via atomic database function `execution.next_fencing_token('action:' || action_id)`.
5. Updates execution record: assigns `worker_id`, `lease_expires_at = now() + duration`, `last_fencing_token = token`, increments `version`, sets `status = 'DISPATCHING'`.

### 4.2 Heartbeat Lease Renewal

Active workers extend lease validity via `POST /api/v1/executions/{id}/lease/renew`:
- Requires `worker_id` and `fencing_token`.
- Validates active lease ownership.
- Rejects stale workers whose lease already expired or who present an obsolete fencing token with **HTTP 409 Conflict** (`STALE_WORKER` or `LEASE_EXPIRED`).

### 4.3 Stale Worker Fencing

If a worker pauses (e.g. GC pause, network partition) past `lease_expires_at`:
1. Another worker acquires the lease, generating a strictly higher fencing token $T_2 > T_1$.
2. When the delayed worker wakes and attempts any mutation with $T_1$, the database rejects the write fail-closed.

---

## 5. Transactional Dispatch Intent & Outbox Pattern

To eliminate the dual-write hazard between the application database and downstream dispatch queues, dispatch intent is coupled transactionally to the execution record:

### 5.1 Outbox Schema (`execution.dispatch_outbox`)

- `id`: UUID (Primary Key)
- `tenant_id`: UUID (Foreign Key to `identity.tenants.id`)
- `action_id`: UUID (Unique per tenant)
- Composite Foreign Key: `(tenant_id, action_id) REFERENCES execution.actions (tenant_id, id) ON DELETE CASCADE`
- `fencing_token`: BigInteger (Synchronized with action lease)
- `status`: String (`UNAUTHORIZED`, `PENDING`, `DISPATCHING`, `PROCESSED`, `FAILED`, `AMBIGUOUS`)
- `payload`: JSONB (Sanitized execution payload; strictly excluded from polling API responses for security minimization)
- `retry_count` / `max_retries`: Integer retry budget
- `next_attempt_after`: Timestamp for exponential backoff

### 5.2 Row-Level Security

`execution.dispatch_outbox` enforces PostgreSQL Row-Level Security:
```sql
ALTER TABLE execution.dispatch_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE execution.dispatch_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_dispatch_outbox ON execution.dispatch_outbox FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
```

---

## 6. Retry Safety & Ambiguous Outcome Quarantine

### 6.1 Confirmed vs. Ambiguous Outcomes

When a worker reports the outcome of an external dispatch (`POST /api/v1/executions/{id}/dispatch/outcome`):
- **Confirmed Success (`SUCCEEDED`):** Target responded with unambiguous success (e.g. HTTP 200 OK). Action transitions to `SUCCEEDED`, outbox marked `PROCESSED`, worker lease released.
- **Confirmed Failure (`FAILED`):** Target unambiguously rejected the request before state change (e.g. HTTP 400 Bad Request, 401 Unauthorized). Action transitions to `FAILED`, outbox marked `FAILED`, worker lease released.
- **Ambiguous Outcome (`UNKNOWN`):** Network timeout (HTTP 504), connection reset mid-transfer, socket hangup, or unparsable response. **It cannot be known whether the remote system executed the side-effect.**

### 6.2 The Ambiguous Quarantine Rule

> **Ambiguous operations MUST NOT be automatically retried.**

When outcome is `UNKNOWN`:
1. Action transitions to `UNKNOWN`.
2. Outbox item transitions to `AMBIGUOUS`. Outbox polling (`/outbox/pending`) strictly excludes `AMBIGUOUS` records.
3. Worker lease is released (`worker_id = NULL`, `lease_expires_at = NULL`).
4. An immutable audit event `DISPATCH_OUTCOME_AMBIGUOUS` is written to `evidence.pending_events`.
5. Resolution requires explicit reconciliation (automated reconciliation job or manual operator probe). The state machine permits transition from `UNKNOWN` solely to `SUCCEEDED` or `FAILED`.

---

## 7. Central Fail-Closed Dispatch Authorization Gate

Prior to transmitting any byte over the wire, dispatch workers evaluate the central gate (`GET /api/v1/executions/{id}/dispatch/gate` or `ExecutionService.verify_dispatch_eligibility`).

The gate enforces all 12 authoritative database boundary conditions with pessimistic row locking (`SELECT ... FOR UPDATE`):
1. **Tenant Context & Action Existence:** Action exists within the caller's authenticated tenant boundary.
2. **Authoritative Authorization Reference:** Action possesses an authoritative cryptographic assertion reference (`authorization_ref IS NOT NULL`). Un-authorized or self-authorized actions are rejected fail-closed.
3. **Eligible Lifecycle State:** Status is actively eligible for dispatch (`AUTHORIZED`, `QUEUED`, or `DISPATCHING`).
4. **Execution Window Freshness:** Action has not elapsed its expiration window (`expires_at IS NULL OR expires_at > now`).
5. **Leaseholder Ownership:** The authenticated worker identity (`principal.principal_id`) matches the active leaseholder (`action.worker_id`).
6. **Monotonic Fencing Token Match:** The worker-supplied fencing token strictly matches the current action fencing token (`action.last_fencing_token`).
7. **Lease Freshness:** The worker lease has not expired (`lease_expires_at IS NOT NULL AND lease_expires_at > now`).
8. **Outbox Cardinality Invariant:** Exactly one corresponding dispatch outbox record exists for the action (`len(outbox_records) == 1`).
9. **Outbox Status Eligibility:** Outbox status is actively eligible for dispatch (`PENDING` or `DISPATCHING`).
10. **Outbox Relational Integrity:** Outbox `tenant_id` and `action_id` strictly match the action's relational keys.
11. **Fencing Token Synchronization:** During active dispatch, outbox fencing token matches the action fencing token.
12. **Terminal & Ambiguity Prohibition:** Neither the action nor the outbox item is in a terminal, cancelled, failed, or quarantined ambiguous state.

> **Security Architecture Note:** The dispatch gate verifies database-level execution authorization, worker ownership, and fencing token validity. It coordinates dispatch intent within the database boundary. The physical transmission of outbound network side-effects is governed by the **Milestone 3 Egress Boundary**, which enforces wire payload hash integrity and destination policy at the physical network edge.

---

## 8. Distributed Systems Reality: No Exactly-Once Side Effects

PROOFRAIL documents the fundamental constraint of distributed systems:

> **No software system communicating over an unreliable network can guarantee exactly-once execution of external side-effects (The Two Generals' Problem).**
>
> If a remote HTTP request is sent and the connection drops before receiving a response, the remote system may have committed the transaction or dropped it. Retrying blindly risks double-charging or duplicate provisioning; abandoning blindly risks state divergence.
>
> **PROOFRAIL guarantees:**
> 1. Exactly-once durable recording of execution intent.
> 2. At-most-once execution attempt coordination per fencing token.
> 3. Monotonic fencing to render stale workers harmless.
> 4. Fail-closed quarantine of ambiguous outcomes to prevent automated double-execution.
> 5. Verifiable audit ledger of all state transitions and attempts.

---

## 9. API Reference Summary

| Method | Endpoint | Description | Required Permissions | Status Codes |
|---|---|---|---|---|
| `POST` | `/api/v1/executions` | Submit action execution (idempotent, PROPOSED) | `actions:propose` | 201 Created, 200 OK (replay), 409 Conflict |
| `GET` | `/api/v1/executions/{id}` | Retrieve execution record | `actions:read` | 200 OK, 403 Forbidden, 404 Not Found |
| `POST` | `/api/v1/executions/{id}/authorize` | Authoritatively authorize action via M1 assertion | `actions:authorize` (Admin/OrgAdmin only) | 200 OK, 401 Unauthorized, 403 Forbidden, 409 Conflict |
| `POST` | `/api/v1/executions/{id}/transitions` | Request caller cancellation (CANCELLED only) | `actions:cancel` | 200 OK, 403 Forbidden, 409 Conflict |
| `POST` | `/api/v1/executions/{id}/lease/acquire` | Acquire worker lease & fence (Agent only) | `actions:lease` | 200 OK, 403 Forbidden, 409 Conflict |
| `POST` | `/api/v1/executions/{id}/lease/renew` | Heartbeat lease extension (Agent only) | `actions:lease` | 200 OK, 403 Forbidden, 409 Conflict |
| `POST` | `/api/v1/executions/{id}/lease/release` | Surrender lease (Agent only) | `actions:lease` | 200 OK, 403 Forbidden, 409 Conflict |
| `GET` | `/api/v1/executions/{id}/dispatch/gate` | Verify 12-condition dispatch gate (Agent only) | `actions:dispatch` | 200 OK, 403 Forbidden |
| `GET` | `/api/v1/executions/outbox/pending` | Poll pending dispatch intents (Agent only, minimal metadata) | `actions:dispatch` | 200 OK, 403 Forbidden |
| `POST` | `/api/v1/executions/{id}/dispatch/outcome` | Record external outcome (Agent only) | `actions:outcome` | 200 OK, 403 Forbidden, 409 Conflict, 422 Unprocessable |
