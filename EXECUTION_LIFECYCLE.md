# PROOFRAIL — Action Execution Lifecycle & State Machine

## 1. Lifecycle Overview & Architecture

Every action handled by PROOFRAIL passes through a deterministic, state-machine-governed lifecycle divided into five sequential phases:

```
[Phase 0: Ingress & Validation]
               │
               ▼
[Phase 1: Policy Evaluation & HITL Approval Gate]
               │
               ▼
[Phase 2: Durable Mutation Execution (Fenced & Sandboxed Adapter)]
               │
               ▼
[Phase 3: Independent Ground-Truth Verification]
               │
               ▼
[Phase 4: Cryptographic Sealing & Terminal Evidence Receipt]
```

If a state mismatch or indeterminate network drop occurs, execution branches into **Phase 5: Reconciliation, Quarantine & 3-Tier Compensation**.

---

## 2. Request & Execution Lifecycle Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor Agent as AI Agent (Client)
    participant Gateway as API Gateway (FastAPI)
    participant Redis as Redis (Fast-Lock & Lease)
    participant Policy as CEL Policy Engine
    participant DB as PostgreSQL (State & Fencing Counter)
    participant Temporal as Temporal Orchestrator
    actor Operator as Human Reviewer (Dashboard)
    participant Proxy as Controlled Egress Proxy (proofrail-egress-proxy)
    participant Target as External Target API (e.g. Stripe)
    participant Evidence as Evidence Ledger (Micro-Batch)

    Agent->>Gateway: POST /api/v1/actions/propose (invocation_id)
    Gateway->>Gateway: Validate Schema & Auth Scopes
    Gateway->>Gateway: Generate Authoritative UUIDv7 operation_id

    %% Tier 1 Lock
    Gateway->>Redis: SET lock:idem:{hash} NX PX 15000 (Lease Heartbeat)
    alt Lock Already Held
        Redis-->>Gateway: Lock Held (In-Flight Duplicate)
        Gateway-->>Agent: HTTP 409 Conflict (Retry-After: 5)
    end
    Redis-->>Gateway: Lock Acquired

    %% Policy Check
    Gateway->>Policy: Evaluate Action Proposal against CEL Rules
    alt Policy DENY
        Policy-->>Gateway: DENIED (Risk: 1.0)
        Gateway->>Redis: DEL lock:idem:{hash}
        Gateway-->>Agent: HTTP 403 Forbidden
    else Policy REQUIRE_APPROVAL or ALLOW
        Policy-->>Gateway: Policy Decision Result
    end

    %% State Commit & Workflow Dispatch
    Gateway->>DB: INSERT INTO execution.actions (Status: PROPOSED, operation_id)
    Gateway->>Temporal: Start Workflow: ActionExecutionWorkflow (operation_id)
    Gateway-->>Agent: HTTP 202 Accepted (Tracking URL & Action ID)

    %% Human Approval Path
    opt Requires Human Approval
        Temporal->>Operator: Dispatch Notification (Dashboard / Slack)
        Temporal->>Temporal: wait_condition(signal: approval_received, timeout: 12h)
        Operator->>Gateway: POST /api/v1/approvals/{id}/decision (APPROVE)
        Gateway->>Temporal: Signal Workflow: approval_received(APPROVE)
    end

    %% Phase 2: Mutation Execution & Global Fencing
    Temporal->>DB: BEGIN TX 1; Advance global_action_fencing & register active fence action:{id} (FOR UPDATE); COMMIT TX 1;
    DB-->>Temporal: Fencing Token: 42 (Registered in Global Fencing State)
    Temporal->>DB: BEGIN TX 2; SELECT current_token FROM fencing_coordination WHERE counter_name='action:'||:id FOR SHARE;
    DB-->>Temporal: current_token = 42 (Matches Token 42)
    Temporal->>DB: UPDATE actions SET status='EXECUTING', last_fencing_token=42 WHERE id=:id AND status='PROPOSED'; COMMIT TX 2;
    DB-->>Temporal: OK (Status: EXECUTING Committed; Row Locks Released)
    Note over Temporal,DB: Invariant: Fencing Token & EXECUTING status committed BEFORE outbound dispatch!
    Note over Temporal: PostgreSQL row locks released upon COMMIT TX 2!
    
    %% Outbound Dispatch via Mandatory Controlled Egress Proxy
    Temporal->>Proxy: Dispatch Mutation (mTLS + Dispatch Ticket [Token: 42, OpID: UUIDv7])
    Proxy->>DB: BEGIN TX_ADMIT; SELECT current_token FROM fencing_coordination WHERE counter_name='action:'||:id FOR SHARE;
    alt Token Mismatch at Admission (current_token != 42; Stale or Future Token)
        DB-->>Proxy: current_token != 42
        Proxy->>DB: ROLLBACK;
        Proxy-->>Temporal: HTTP 409 Conflict (TOKEN_MISMATCH_REJECTED; Zero Wire Packets)
        Temporal->>Temporal: Abort Dispatch; Raise FencingTokenMismatchError
    else Strict Token Match (current_token == 42)
        DB-->>Proxy: current_token = 42
        Proxy->>DB: INSERT INTO egress_journal (status='ADMITTED', fencing_token=42); COMMIT TX_ADMIT;
        
        %% Durable Dispatch Gate Acquisition
        Proxy->>DB: BEGIN TX_AUTHORIZE_GATE; SELECT gate_state FROM action_dispatch_gates WHERE action_id=:id FOR UPDATE;
        Proxy->>DB: UPDATE action_dispatch_gates SET gate_state='AUTHORIZED', active_fencing_token=42; UPDATE egress_journal SET status='AUTHORIZED'; COMMIT;
        Note over Proxy,DB: Gate durably acquired in PostgreSQL! (Zero open DB transaction across HTTP)
        
        Proxy->>Proxy: Resolve DNS & Initiate TCP/TLS Handshake (CONNECTING: Zero HTTP Payload Sent)
        
        %% Step 3: Revalidate Gate & Commit TX_START_TRANSMISSION
        Proxy->>DB: BEGIN TX_START_TRANSMISSION; SELECT gate_state FROM action_dispatch_gates WHERE action_id=:id FOR UPDATE;
        alt Fence Advanced During Pause (Gate Cancelled by Worker B)
            DB-->>Proxy: gate_state = 'CANCELLED' / active_fencing_token != 42
            Proxy->>DB: ROLLBACK;
            Proxy->>Proxy: Close TCP Socket Immediately
            Proxy-->>Temporal: DispatchGateRevokedError (Zero Request Bytes Sent to Target)
        else Gate Still Valid
            Proxy->>DB: UPDATE action_dispatch_gates SET gate_state='TRANSMISSION_AUTHORIZED'; UPDATE egress_journal SET status='TRANSMISSION_AUTHORIZED'; COMMIT;
            Note over Proxy,DB: Event 1 Committed: TRANSMISSION_AUTHORIZED (Durable WAL authorization; no claim bytes written yet)
            
            %% Step 4: First Local Socket Write (Non-atomic with DB Commit)
            Proxy->>Target: Event 2: Local Socket Write (Stream HTTP Bytes + Dynamic Vault Creds)
            
            alt Socket Dropped / Timeout / Proxy Pause (TRANSMITTED_AMBIGUOUS)
                Target--xProxy: TCP Reset / HTTP 504 / Connection Drop
                Proxy->>DB: UPDATE action_dispatch_gates SET gate_state='TRANSMITTED_AMBIGUOUS'; UPDATE egress_journal SET status='TRANSMITTED_AMBIGUOUS';
                Proxy-->>Temporal: EgressAmbiguousOutcomeError
                Temporal->>DB: BEGIN TX 3; SELECT ... FOR SHARE; UPDATE actions SET status = 'INDETERMINATE'; COMMIT TX 3;
                Note over Temporal: Gate locked! Cannot release without POSITIVE PROXY ISOLATION and Phase 3 verification!
            else HTTP 200 OK
                Target-->>Proxy: Event 3: Remote Execution Confirmed (HTTP 200 OK + Payload)
                Proxy->>DB: UPDATE action_dispatch_gates SET gate_state='COMPLETED'; UPDATE egress_journal SET status='COMPLETED';
                Proxy-->>Temporal: HTTP 200 OK + Sanitized Response
                Temporal->>DB: BEGIN TX 3; SELECT ... FOR SHARE (Token check 42); UPDATE actions SET status='MUTATION_APPLIED'; INSERT INTO action_attempts ...; COMMIT TX 3;
            end
        end
    end

    %% Phase 3: Independent Verification
    Temporal->>DB: UPDATE actions SET status = 'VERIFYING'
    Temporal->>Target: Out-of-Band State Probe (Read Query)
    Target-->>Temporal: Current Ground-Truth State
    Temporal->>Temporal: Evaluate Assertion Predicates

    alt Verification Assertion PASSED
        Temporal->>DB: UPDATE actions SET status = 'VERIFIED_SUCCESS'
        Temporal->>Evidence: Stage Event (evidence.pending_events)
        Temporal->>Redis: DEL lock:idem:{hash}
        Temporal->>Agent: Terminal Notification (Webhook / SSE)
    else Verification Assertion DETERMINISTIC MISMATCH (VERIFICATION_FAILED)
        Temporal->>DB: UPDATE actions SET status = 'VERIFICATION_FAILED'
        Temporal->>Temporal: Dispatch RecoveryWorkflow (3-Tier Compensation)
    else Verification TIMEOUT REACHED (VERIFICATION_TIMED_OUT)
        Temporal->>DB: UPDATE actions SET status = 'VERIFICATION_TIMED_OUT'
        Temporal->>DB: UPDATE actions SET status = 'MANUAL_INTERVENTION_REQUIRED'
        Note over Temporal: Inconclusive! Do NOT auto-rollback. Alert human on-call.
    end
```

---

### 2.1 Pre-Dispatch Commitment & Distributed Fencing Boundaries

#### Strict Commit Ordering & The TX1-to-TX2 Race Elimination
Before transmitting any outbound mutation over the external network, PROOFRAIL enforces a two-stage pre-dispatch database commitment. Crucially, **TX 2 must validate the authoritative active fence** to eliminate the TX1-to-TX2 race condition:

##### The TX1-to-TX2 Race Scenario:
1. Worker A acquires token $T = 10$ and registers active fence `action:{action_id}` with token 10 in TX 1.
2. Worker A pauses (GC pause or network blip) *before* performing TX 2.
3. Worker B is dispatched (lease timeout or failover) and registers token $T+1 = 11$ in TX 1.
4. Worker A wakes up and attempts TX 2.
- **The Defect:** If TX 2 only checked `actions.last_fencing_token < 10`, since `last_fencing_token` in `actions` was 0, Worker A would succeed, enter `EXECUTING`, and dispatch an external mutation! Worker B would subsequently also dispatch an external mutation, causing a catastrophic duplicate external charge.
- **The Resolution:** TX 2 explicitly locks and validates the authoritative active fence `action:{action_id}` using `FOR SHARE`. Worker A reads `current_token = 11`, detects `11 != 10`, immediately rolls back, raises `StaleFencingTokenError`, and **NEVER dispatches the external mutation**.

```sql
-- ============================================================================
-- TRANSACTION 1: Token Allocation & Conflicting Exclusive Lock Registration
-- ============================================================================
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- 1. Advance cluster-wide monotonic counter
UPDATE execution.fencing_coordination
SET current_token = current_token + 1,
    updated_at = clock_timestamp()
WHERE counter_name = 'global_action_fencing'
RETURNING current_token; -- Yields :fencing_token (e.g. 10 or 11)

-- 2. Register active fence with conflicting exclusive lock (held until COMMIT)
INSERT INTO execution.fencing_coordination (counter_name, current_token, updated_at)
VALUES ('action:' || :action_id, :fencing_token, clock_timestamp())
ON CONFLICT (counter_name) DO UPDATE
SET current_token = EXCLUDED.current_token,
    updated_at = clock_timestamp()
WHERE execution.fencing_coordination.current_token < EXCLUDED.current_token;

COMMIT;

-- ============================================================================
-- TRANSACTION 2: Pre-Dispatch Commitment & Active Fence Validation (EXECUTING)
-- ============================================================================
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- Step 1: Explicitly lock the authoritative fence row in SHARE mode
SELECT current_token 
FROM execution.fencing_coordination 
WHERE counter_name = 'action:' || :action_id 
FOR SHARE;
-- Fetches :db_current_token

-- Step 2: Validate token in application layer
-- IF :db_current_token != :fencing_token THEN
--     ROLLBACK;
--     RAISE StaleFencingTokenError(held=:fencing_token, current=:db_current_token);
-- END IF;

-- Step 3: Protected state update
UPDATE execution.actions
SET status = 'EXECUTING',
    last_fencing_token = :fencing_token,
    updated_at = clock_timestamp()
WHERE id = :action_id
  AND last_fencing_token < :fencing_token
  AND status = 'PROPOSED';

-- Step 4: Validate row count and commit
-- IF ROWCOUNT != 1 THEN ROLLBACK; RAISE ConcurrentStateMutationError; END IF;

COMMIT;
```
Outbound network dispatch occurs **strictly after** TX 1 and TX 2 have both successfully committed.

#### Explicit Fencing-Row Locking Protocol Across All Protected Mutations (TX 3+)
An ordinary conditional update on the action row (`WHERE last_fencing_token < :fencing_token`) or `UPDATE ... FROM` clause does **not** acquire row locks in PostgreSQL. Under `READ COMMITTED`, it only reads an MVCC snapshot.

Therefore, **every protected database mutation** (TX 3 mutation applied, TX 3b indeterminate, attempt insertions, verification updates, recovery sagas, and quarantine resolutions) executes the explicit 4-step locking protocol:

```sql
-- ============================================================================
-- TRANSACTION 3: Commit Mutation Applied & Log Execution Attempt
-- ============================================================================
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- 1. Explicitly acquire FOR SHARE lock on authoritative fencing row
-- Remains held throughout transaction until COMMIT or ROLLBACK.
SELECT current_token 
FROM execution.fencing_coordination 
WHERE counter_name = 'action:' || :action_id 
FOR SHARE;

-- 2. Token comparison check
-- IF current_token != :fencing_token THEN
--     ROLLBACK;
--     RAISE StaleFencingTokenError;
-- END IF;

-- 3. Protected action update
UPDATE execution.actions
SET status = 'MUTATION_APPLIED',
    last_fencing_token = :fencing_token,
    updated_at = clock_timestamp()
WHERE id = :action_id
  AND last_fencing_token <= :fencing_token
  AND status = 'EXECUTING';

-- 4. Record execution attempt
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

-- IF ROWCOUNT != 1 THEN ROLLBACK; RAISE ConcurrentStateMutationError; END IF;

COMMIT;
```

#### Deadlock Prevention & Concurrency Guarantees
- **Strict Lock Ordering:** Transactions always acquire locks in canonical order:
  1. `execution.fencing_coordination` (`FOR SHARE` for mutations; `FOR UPDATE` for fence registration).
  2. `execution.actions` (`FOR UPDATE`).
  3. Child tables (`action_attempts`, `reconciliation_jobs`, `quarantined_entities`).
  Because all concurrent transactions traverse the resource graph in identical order, cyclical wait conditions (AB/BA deadlocks) are mathematically impossible.
- **Lock Modes & Non-Blocking Readers:** Mutation transactions acquire `FOR SHARE` on the fencing row. Multiple concurrent read probes or verification tasks on the same action can hold `FOR SHARE` simultaneously. Registration of a newer token acquires `FOR UPDATE`, conflicting with and serializing against active mutations.
- **Isolation Level:** `READ COMMITTED`. When Worker A executes `SELECT ... FOR SHARE`, if Worker B is committing TX 1, Worker A blocks until TX 1 commits, and then immediately sees Worker B's committed token.
- **Deadlock / Timeout Retry Policy:** On transient PostgreSQL error `40P01` or `55P03`, workers roll back and retry with exponential jitter backoff ($50\text{ms}$ base, max $500\text{ms}$, 3 retries).

---

### 2.2 The Concurrency-Safe Dispatch Boundary, Linearization Point & Egress Crash Recovery

#### 2.2.1 The Post-Commit Dispatch Race & Inadequacy of Worker-Side Checks Alone
While the PostgreSQL fencing-row locking protocol rigorously protects internal database state transitions, an external HTTP dispatch occurs **strictly after TX 2 commits and releases its row locks**. 

Consider this concrete race condition:
1. **Worker A** acquires token $T = 10$ in TX 1.
2. **Worker A** validates token 10 and commits TX 2 (`EXECUTING`). Upon commit, **all PostgreSQL locks held by TX 2 are completely released**.
3. **Worker A pauses** (e.g., JVM/Python garbage collection freeze, hypervisor CPU throttle, or OS network stack stall) immediately *before* sending the external HTTP request across the TCP socket.
4. **Worker B** is spawned (or lease timeout expires), acquires token $T = 11$ in TX 1, validates token 11 against the active fence, and commits its TX 2 (`EXECUTING`).
5. **Worker B** proceeds to outbound dispatch and transmits its external HTTP mutation to the target system.
6. **Worker A wakes up** from its pause and attempts to transmit its stale external mutation across the network.

> [!CRITICAL]
> **PostgreSQL Row Locks Cannot Protect External Network Sockets After Commit.**
> Once a database transaction issues `COMMIT`, its row locks (`FOR SHARE`, `FOR UPDATE`) cease to exist. A database engine cannot intercept, block, or recall TCP packets transmitted by an operating system socket after transaction completion.
> 
> Furthermore, **a worker-side Just-In-Time (JIT) check alone is NOT a sufficient safety mechanism**. A worker can execute a local JIT check, find its token valid, and then immediately suffer an OS thread preemption, hypervisor throttle, or socket buffer stall *before* or *during* TCP packet transmission. Distributed safety cannot rely on voluntary self-policing by potentially stalled or zombie workers.

---

#### 2.2.2 Durable Per-Action Dispatch Gate & Exact Linearization Point

To resolve the vulnerability where a newer fencing token could become active after authorization commit but before socket transmission, PROOFRAIL introduces an explicit, durable per-action dispatch gate (`execution.action_dispatch_gates`) in PostgreSQL.

##### 1. Why Redis Pub/Sub & Redis Leases Alone Fail as Correctness Mechanisms
- **Pub/Sub Loss:** Redis Pub/Sub is fire-and-forget; network blips, buffer overflows, or proxy restarts drop invalidation messages without replay. Correctness cannot depend on Pub/Sub delivery.
- **Lease Invalidity:** A valid Redis lease does not establish that a token is globally current in PostgreSQL; conversely, lease expiration does not independently authorize transmission or imply fence advancement.
- **Strict Token Equality Invariant:** Dispatch tickets must satisfy `ticket.fencing_token == authoritative_current_token`. Both stale tokens (`< current_token`) and unexpected future tokens (`> current_token`) must be rejected deterministically.

##### 2. The Seven Discrete Transmission Boundary States
Every outbound dispatch lifecycle is backed by two coordinating tables in PostgreSQL: `execution.action_dispatch_gates` (coordination gate) and `execution.egress_journal` (wire ledger):

| State Name | Operational Definition & System Boundary | Proves | Cannot Prove |
| :--- | :--- | :--- | :--- |
| **`ADMITTED`** | Dispatch ticket validated by proxy; journal entry created; request buffered in proxy queue. | Valid ticket matched active fence at admission time; request accepted for queueing. | **Does NOT prove** socket will open or request will transmit. No socket opened. |
| **`AUTHORIZED`** | Proxy acquired the durable dispatch gate in PostgreSQL (`TX_AUTHORIZE_GATE`). | Proxy owns the dispatch gate under token $T$; lease heartbeat active. | **Does NOT prove** socket is connected or bytes sent. If Worker B registers token $T+1$ before transmission authorization, gate is safely revoked with zero wire side effects. |
| **`CONNECTING`** | Proxy is actively resolving DNS and executing TCP SYN / TLS handshake with target. | Outbound network socket path is opening. | **Does NOT prove** target application accepted connection or received HTTP data. Zero HTTP request bytes sent. |
| **`TRANSMISSION_AUTHORIZED`** | Proxy committed `TX_START_TRANSMISSION` in PostgreSQL WAL. | Durable transmission authorization committed in DB; fence advancement is locked out. | **Crucially, does NOT prove bytes were written to the socket yet.** A crash here requires positive isolation before gate release. |
| **`TRANSMITTED_AMBIGUOUS`**| Socket severed, timeout (504), or proxy crash occurred after `TRANSMISSION_AUTHORIZED`. | Transmission was authorized and may have been flushed across wire. | **Cannot prove** target state (committed, rejected, or dropped). Outcome unknown until Phase 2 probe queries target. |
| **`COMPLETED`** | Complete HTTP response received from target and durably recorded in `action_attempts`. | Target processed request; response persisted; gate released to `IDLE`. | Does not prove asynchronous business side effects (e.g. downstream webhooks); verified in Phase 2. |
| **`CANCELLED`** | Dispatch authorization aborted before transmission authorization was committed. | Zero HTTP request bytes reached the target; gate released to `IDLE`. | N/A (External state guaranteed untouched). |

##### 3. The Concurrency-Safe Dispatch Gate Protocol & Standardized Transmission Sequence

The protocol decomposes dispatch authorization and wire transmission across separate, sub-millisecond database transactions, **guaranteeing zero open PostgreSQL transactions across HTTP socket calls**.

PROOFRAIL standardizes on one exact 5-step sequence across all documents, implementations, and crash tests:
1. **Step 1: Acquire Durable Gate (`TX_AUTHORIZE_GATE`):** Validate ticket token against active fence; acquire gate in PostgreSQL with 10-second heartbeat lease (`heartbeat_expires_at`); set `gate_state = 'AUTHORIZED'`.
2. **Step 2: Establish TCP/TLS Connection (`CONNECTING`):** Resolve DNS, perform TCP 3-way handshake, and complete TLS negotiation. The socket is now connected, but **zero HTTP request bytes** are transmitted.
3. **Step 3: Revalidate Gate & Commit Authorization (`TX_START_TRANSMISSION`):** Under `FOR UPDATE` lock, verify gate remains `AUTHORIZED` and token matches. Commit `gate_state = 'TRANSMISSION_AUTHORIZED'`. This is **Event 1 (Durable Transmission Authorization Commit)**.
4. **Step 4: Begin Writing Request Bytes (First Local Socket Write):** Stream HTTP headers and body to the local OS kernel socket buffer (`send()` / `write()`) with dynamic Vault credentials injected. This is **Event 2 (Local Socket Write)**.
5. **Step 5: Persist Response or Mark Outcome Ambiguous (`TX_RELEASE_GATE`):** Record response in `action_attempts` and transition gate to `COMPLETED`, or mark outcome `TRANSMITTED_AMBIGUOUS` on connection drop/timeout.

> [!IMPORTANT]
> **Clarification of Events & Non-Atomicity (Corrected Linearization Terminology):**
> PROOFRAIL formally separates three distinct, non-atomic events:
> 1. **Event 1: Durable Transmission Authorization Commit (`TX_START_TRANSMISSION`):** State transitions to `TRANSMISSION_AUTHORIZED` in PostgreSQL WAL. This commits the authorization to transmit and locks out fence advancement. No claim is made that bytes have reached the wire yet.
> 2. **Event 2: First Local Socket Write:** Proxy flushes HTTP request bytes to the local host OS socket buffer (`send()` / `write()`).
> 3. **Event 3: Remote Receipt / Execution:** The remote server receives, parses, and executes the HTTP mutation.
> 
> **These events are fundamentally non-atomic.** A database commit does not write bytes to an external wire, and a local socket write does not guarantee remote target receipt or processing.

```sql
-- ============================================================================
-- TRANSACTION 1: Dispatch Gate Acquisition (TX_AUTHORIZE_GATE)
-- ============================================================================
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- Step 1: Explicitly lock the dispatch gate for this action
SELECT gate_state, active_fencing_token
FROM execution.action_dispatch_gates
WHERE action_id = :action_id
FOR UPDATE;

-- Step 2: Strict Token Equality & Gate Availability Check
-- IF active_fencing_token != :ticket_fencing_token OR gate_state NOT IN ('IDLE', 'CANCELLED', 'ADMITTED') THEN
--     ROLLBACK;
--     RAISE DispatchGateAdmissionRejectedError('Token mismatch or gate currently held');
-- END IF;

-- Step 3: Acquire durable gate with 10-second heartbeat lease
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

COMMIT; -- *** GATE ACQUIRED: Proxy is authorized to initiate TCP/TLS connection ***

-- ============================================================================
-- STEP 2: ESTABLISH TCP/TLS CONNECTION (CONNECTING)
-- Open socket, perform handshake; ZERO HTTP payload bytes transmitted
-- ============================================================================

-- ============================================================================
-- TRANSACTION 2: Pre-Socket Transmission Authorization (TX_START_TRANSMISSION)
-- Executed strictly BEFORE writing first request byte to socket
-- ============================================================================
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- Step 1: Validate gate ownership under row lock
SELECT gate_state, active_fencing_token
FROM execution.action_dispatch_gates
WHERE action_id = :action_id
FOR UPDATE;

-- Step 2: Revocation Check
-- IF gate_state != 'AUTHORIZED' OR active_fencing_token != :ticket_fencing_token THEN
--     ROLLBACK;
--     RAISE DispatchGateRevokedError('Gate was revoked by newer fencing token registration');
-- END IF;

-- Step 3: Atomic transition to TRANSMISSION_AUTHORIZED
UPDATE execution.action_dispatch_gates
SET gate_state = 'TRANSMISSION_AUTHORIZED',
    updated_at = clock_timestamp()
WHERE action_id = :action_id;

UPDATE execution.egress_journal
SET status = 'TRANSMISSION_AUTHORIZED',
    dispatched_at = clock_timestamp()
WHERE id = :journal_id;

COMMIT; -- *** EVENT 1: DURABLE TRANSMISSION AUTHORIZATION COMMITTED (Blocks fence advancement) ***

-- ============================================================================
-- STEP 4: FIRST LOCAL SOCKET WRITE (EVENT 2)
-- Stream HTTP request headers and payload to kernel socket buffer (send() / write())
-- Dynamic Vault credentials injected; non-atomic with database commit
-- ============================================================================
```

##### 4. Fence Advancement Behavior & Race Coordination
When Worker B attempts to register a newer token $T+1$ in `TX_REGISTER_FENCE`:
```sql
BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- 1. Advance global counter
UPDATE execution.fencing_coordination
SET current_token = current_token + 1
WHERE counter_name = 'global_action_fencing'
RETURNING current_token; -- Yields T+1

-- 2. Coordinate with durable dispatch gate under FOR UPDATE lock
SELECT gate_state, active_fencing_token, active_journal_id
FROM execution.action_dispatch_gates
WHERE action_id = :action_id
FOR UPDATE;

-- EVALUATE GATE STATE:
-- Case 1: gate_state IN ('IDLE', 'CLOSED', 'COMPLETED', 'CANCELLED')
--   Safe to advance. Set active_fencing_token = T+1, gate_state = 'IDLE'.
-- Case 2: gate_state = 'ADMITTED'
--   Cancel queued journal entry: UPDATE egress_journal SET status = 'CANCELLED'. Advance fence.
-- Case 3: gate_state IN ('AUTHORIZED', 'CONNECTING') (Transmission NOT yet authorized/started)
--   Safely revoke authorization before bytes hit the wire:
--   UPDATE execution.egress_journal SET status = 'CANCELLED' WHERE id = :active_journal_id;
--   UPDATE execution.action_dispatch_gates SET gate_state = 'CANCELLED' WHERE action_id = :action_id;
--   Advance fence to T+1, set gate_state = 'IDLE'.
--   [When Worker A's proxy calls TX_START_TRANSMISSION, it finds gate_state='CANCELLED' and T+1!=T,
--    aborts with DispatchGateRevokedError, and sends ZERO bytes to target!]
-- Case 4: gate_state IN ('TRANSMISSION_AUTHORIZED', 'TRANSMITTED_AMBIGUOUS')
--   Transmission already authorized or ambiguous! Cannot recall wire bytes!
--   ROLLBACK;
--   RAISE ActiveTransmissionInProgressError('Cannot advance fence while mutation is authorized or in-flight');
COMMIT;
```

> [!IMPORTANT]
> **No Distributed Atomicity Across External Sockets.**
> PROOFRAIL does NOT claim that PostgreSQL and an external TCP socket participate in one atomic transaction. Database locks cannot span an outbound HTTP request. Linearization guarantees that transmission authorization is serialized with fence advancement, while post-commit wire transmissions are governed by crash points and out-of-band verification.

---

#### 2.2.3 Universal Controlled Egress Routing Policy

> [!CRITICAL]
> **Universal Egress Policy: ALL Outbound Mutations Route Through the Proxy.**
> Every outbound external mutation across **ALL target classes (Class 1, Class 2, and Class 3)** must route through the Controlled Egress Proxy (`proofrail-egress-proxy`). Worker pods have zero direct internet access (`CIDR 0.0.0.0/0:443 DENY` via Kubernetes NetworkPolicies).

The proxy applies endpoint-specific controls strictly according to the target's registered **Endpoint Capability Declaration**:
- **Class 1 Endpoints (Native Idempotency Key):** Proxy verifies ticket token, acquires dispatch gate, logs `egress_journal`, injects dynamic Vault credentials, injects the authoritative UUIDv7 `operation_id` into the downstream idempotency header (e.g. `Idempotency-Key`), and safely retries ambiguous outcomes adhering to the endpoint's verified idempotency contract.
- **Class 2 Endpoints (Conditional Preconditions):** Proxy verifies ticket token, acquires dispatch gate, logs `egress_journal`, injects dynamic Vault credentials, injects and validates precondition headers (e.g. `If-Match: ETag`), and natively handles `HTTP 412 Precondition Failed`.
- **Class 3 Endpoints (Non-Cooperating Legacy):** Proxy enforces the full serialized dispatch gate protocol, linearizes dispatch authorization, tracks crash points, and on ambiguous outcomes strictly prohibits retries, blocking further mutations until Phase 2 out-of-band verification and quarantine resolve the gate.

---

#### 2.2.4 Durable Egress Journal States, Crash Points & Recovery

PROOFRAIL maps every outbound transmission against six discrete crash points:

```
┌──────────────┐   CP 1   ┌──────────────┐   CP 2   ┌──────────────┐   CP 3   ┌──────────────┐
│ TX_AUTHORIZE │ ───────► │    Socket    │ ───────► │ First Req    │ ───────► │  Final Req   │
│ Gate (WAL)   │          │  Connection  │          │    Byte      │          │     Byte     │
└──────────────┘          └──────────────┘          └──────────────┘          └──────────────┘
                                                                                      │
                                                                                 CP 4 │
                                                                                      ▼
┌──────────────┐   CP 6   ┌──────────────┐   CP 5   ┌──────────────┐          ┌──────────────┐
│  TX 3 Record │ ◄─────── │ DB Attempt   │ ◄─────── │  Target Res  │ ◄─────── │ Target Proc  │
│  Applied     │          │  Commit      │          │    Receipt   │          │  (In-Flight) │
└──────────────┘          └──────────────┘          └──────────────┘          └──────────────┘
```

##### Crash Points Matrix:
1. **Crash Point 1 (After `TX_AUTHORIZE_GATE` commit, before socket connection):**
   - Gate state: `AUTHORIZED`. Journal state: `AUTHORIZED`. Wire status: Zero bytes sent.
   - Recovery: Proxy crash or pause past `heartbeat_expires_at` allows replacement proxy to cancel gate (`CANCELLED`) and release to `IDLE`. Safe to retry or advance fence.
2. **Crash Point 2 (After socket connection, before `TX_START_TRANSMISSION`):**
   - Gate state: `AUTHORIZED` (CONNECTING). Wire status: TCP handshake complete; zero HTTP payload bytes sent.
   - Recovery: Socket severed by OS on process death; gate revoked if fence advanced; zero mutation applied.
3. **Crash Point 3 (After `TX_START_TRANSMISSION` commit, before/during first request byte write):**
   - Gate state: `TRANSMISSION_AUTHORIZED`. Wire status: Authorization committed in DB WAL; HTTP bytes may be partially buffered or in-flight.
   - Recovery: Transitions conservatively to `TRANSMITTED_AMBIGUOUS`. Gate remains strictly locked. Target may reject truncated request or buffer payload. Phase 2 verification probe and positive execution-environment isolation required before any gate release.
4. **Crash Point 4 (After final request byte sent, awaiting response):**
   - Gate state: `TRANSMISSION_AUTHORIZED`. Wire status: Full HTTP request delivered to target.
   - Recovery: `TRANSMITTED_AMBIGUOUS`. Target is actively processing mutation. Outcome unknown. Gate remains locked.
5. **Crash Point 5 (After response receipt by proxy, before response persisted in DB):**
   - Gate state: `TRANSMISSION_AUTHORIZED`. Wire status: Mutation committed on target; response returned to proxy buffer.
   - Recovery: `TRANSMITTED_AMBIGUOUS`. Gate remains locked until Phase 2 probe confirms external state.
6. **Crash Point 6 (After response persistence committed in DB):**
   - Gate state: `COMPLETED`. Journal state: `COMPLETED`. Wire status: Clean success. Gate released to `IDLE`.

##### Crash Recovery & Positive Proxy Isolation Protocol:

> [!CRITICAL]
> **Heartbeat Expiry Is NOT Proof of Process Termination.**
> A process pause (JVM/Python GC freeze, OS paging, hypervisor CPU throttle, or network partition) stops heartbeat updates, causing `heartbeat_expires_at < clock_timestamp()`. However, **the paused process and its open TCP sockets remain alive in memory**.
> 
> Therefore, PROOFRAIL enforces three fundamental operational rules:
> 1. **Lease Expiry $\ne$ Death:** Heartbeat lease expiration indicates a process is unresponsive; it must **NEVER** be treated as proof that a proxy process is dead or incapable of network transmission.
> 2. **Positive Execution-Environment Isolation Required:** A gate in `TRANSMISSION_AUTHORIZED` or `TRANSMITTED_AMBIGUOUS` must **NEVER** be released until the old proxy execution environment is positively, verifiably fenced from transmitting packets across the network.
> 3. **Unchanged Target State Alone Does NOT Authorize Gate Release:** Reconciliation must **NEVER** release a gate solely because an out-of-band probe observes the target currently unchanged. The target may appear unchanged precisely because the old proxy is paused *immediately before* writing its buffered request bytes!

###### 1. Positive Execution-Environment Fencing Architecture:
PROOFRAIL defines four sequential, verifiable barriers to isolate a stalled or partitioned proxy instance:

1. **Verifiable Process / Pod Termination (Hard Kill):**
   - The orchestrator issues an immediate termination with zero grace period (`kubectl delete pod <proxy_id> --grace-period=0 --force` or host SIGKILL via `pidfd_send_signal`).
   - Termination is considered verified **only** when the container runtime / Kubelet confirms cgroup removal and process termination (`waitpid` / container state `Terminated`, PID absent from host process table).
2. **Multi-Point Network Egress Quarantine & Conntrack Flushed:**
   - **Enforcement Point Specification:** In Kubernetes deployments using Cilium eBPF CNI, network isolation is enforced directly at the eBPF socket/tc egress hook (`cilium_policy`) and host `FORWARD` chain, not merely pod `OUTPUT`. Packets traversing the container veth interface to the host network interface hit the host `FORWARD` path:
     `iptables -I FORWARD -m physdev --physdev-in lxc+ -s <proxy_pod_ip> -j DROP`
     or eBPF tail-call endpoint isolation via `cilium endpoint config <cep_id> DropAll=true`.
   - **Stable Execution Identity (Immune to IP Reuse):** Quarantine rules are anchored to the pod's immutable execution identity: **Pod UID (`metadata.uid`)**, container cgroup path, and Cilium Endpoint ID (CEP ID). Even if the ephemeral IP is subsequently recycled by IPAM to a newly spawned pod, the quarantine applies strictly to the old container endpoint.
   - **Connection Termination & Conntrack Invalidation:** Because established TCP connections bypass SYN-filters, the recovery orchestrator:
     a) Flushes conntrack state: `conntrack -D -s <proxy_pod_ip>` and `conntrack -D -d <target_ip> -s <proxy_pod_ip>`.
     b) Injects TCP RST on active sockets: `ss -K dst <target_ip> dport <target_port> src <proxy_pod_ip>`.
     c) Deletes eBPF connection tracking mappings in Cilium BPF tables.
   - **Drop Verification:** Quarantine is verified by polling the Cilium drop monitor (`cilium monitor --type drop --endpoint <cep_id>`) or asserting packet/byte counter increment on the iptables `FORWARD` drop rule.
   - **Preventing New Network Identity & Credential Re-Acquisition:** Bound ServiceAccount token projections are revoked, SPIFFE/SPIRE workload SVIDs are revoked, and the HashiCorp Vault Kubernetes auth role is instructed to deny token generation for the old Pod UID.
3. **Dynamic Credential Revocation (Containment, Not Isolation):**
   - **Rigorous Distinction:** Credential revocation in Vault Transit / OAuth IdP operates differently across connection phases:
     a) *New Authentication Attempts:* Successfully blocked (Vault token revoked; OAuth token revoked; downstream returns HTTP 401).
     b) *Existing Authenticated Connections (Keep-Alive / HTTP/2):* Many downstream targets do not re-verify credentials on established TLS/HTTP sessions mid-stream. Static Bearer tokens or HMAC headers already computed in proxy memory remain valid until expiry.
     c) *Requests Already Accepted by Target:* Remote server is already executing the mutation; credentials are moot.
   - **Architectural Reality:** Credential revocation is strictly an **additional defense-in-depth layer of containment**, NEVER a substitute for physical process termination or network quarantine.
4. **Handling Unreachable or Partitioned Proxy Hosts (Node STONITH):**
   - If a proxy host experiences a network partition and Kubelet cannot confirm pod termination, the host node is fenced via IPMI / cloud provider API (`aws ec2 stop-instances` / STONITH power cut).
   - **Non-Negotiable Quarantine Rule:** If positive execution-environment isolation **cannot be proven** (e.g., node unreachable and STONITH fails), the gate is **permanently quarantined in `TRANSMITTED_AMBIGUOUS`**, the action is escalated to `MANUAL_INTERVENTION_REQUIRED`, and **all subsequent mutations remain blocked**. Automated gate release is strictly prohibited.

###### 2. The Mandatory Gate-Release Evidence Bundle:
To release a gate from `TRANSMITTED_AMBIGUOUS` to `IDLE` (or retry dispatch), the reconciler must verify four mandatory independent conditions with explicit evidence:
1. **Condition 1: Positive Execution-Environment Isolation Evidence (One of the following verified):**
   - *Evidence 1A (Hard Process Termination):* Host process probe confirms PID absence (`kill -0 <pid>` returns `ESRCH`), container runtime confirms cgroup removal (`/sys/fs/cgroup/...` deleted), and Kubelet reports pod `Failed/Terminated` (exit code 137).
   - *Evidence 1B (Live Process Network Isolation):* eBPF endpoint quarantine active in CNI (`cilium endpoint config <cep_id> DropAll=true`), host `FORWARD` drop rule active for Pod UID and CEP ID, conntrack entries flushed (`conntrack -D`), active TCP connections severed via TCP RST (`ss -K`), and boundary packet drop counter increment verified (> 0).
   - *Evidence 1C (Partitioned Host Fencing):* Hardware Node STONITH confirmation receipt from IPMI / cloud provider API (`instance-state: stopped`).
   *(Non-Negotiable Rule: If positive isolation cannot be proven, the gate remains permanently quarantined in `TRANSMITTED_AMBIGUOUS` and all subsequent mutations remain blocked.)*
2. **Condition 2: Credential Containment Evidence (Mandatory Defense-in-Depth):**
   - Dynamic HashiCorp Vault credential lease or OAuth session token associated with `:journal_id` revoked.
   *(Explicit Boundary: Retained strictly as a mandatory defense-in-depth condition to block new authentication attempts; it is NEVER treated as a substitute for positive process/network isolation, because existing authenticated TCP keep-alive/HTTP2 connections or requests already accepted by the remote target cannot be revoked via API keys.)*
3. **Condition 3: Target Ground-Truth Reconciliation Evidence:**
   - Phase 2 Independent Verification out-of-band probe query confirms external target state is completely unmutated (zero writes or side effects committed).
4. **Condition 4: Transactional Authorization & Audit Evidence:**
   - Gate release executed within PostgreSQL transaction `TX_RELEASE_GATE(status='IDLE')` under `FOR UPDATE` lock, or released by human operator via signed `OPERATOR_RECONCILE_MANUAL` audit receipt in `evidence.evidence_records`.

###### 3. Safe Recovery Procedure for the Pause-and-Resume Scenario:
To resolve the exact scenario where Proxy A pauses after `TX_START_TRANSMISSION` but before its first socket write:
1. **Pause & Expiration:** Proxy A commits `TX_START_TRANSMISSION` (`gate_state = 'TRANSMISSION_AUTHORIZED'`) and pauses. Its heartbeat expires.
2. **Detection & Quarantine:** Replacement Proxy B detects expired lease on `TRANSMISSION_AUTHORIZED` gate. Proxy B transitions gate to `TRANSMITTED_AMBIGUOUS` and action to `INDETERMINATE`.
3. **Positive Isolation Barrier:** Proxy B triggers positive execution-environment isolation against Proxy A (Pod kill or eBPF/FORWARD network quarantine + conntrack flush + dynamic credential lease revocation).
4. **Verification of Isolation:** Orchestrator verifies isolation evidence (cgroup termination or verified network drop counter).
5. **Phase 2 Target Probe:** Only *after* Proxy A is verified isolated, Phase 2 Independent Verification queries the target system out-of-band.
6. **Conditional Gate Release:**
   - If target state is confirmed unmutated AND Proxy A is positively isolated: Reconciler executes `TX_RELEASE_GATE(status='IDLE')`. Safe to retry dispatch.
   - If target state shows mutation applied: Reconciler executes `TX_RELEASE_GATE(status='COMPLETED')` and marks action `VERIFIED_SUCCESS`. Retries are prevented.
   - If target state is anomalous: Action is quarantined in `MANUAL_INTERVENTION_REQUIRED`.
7. **Zombie Resume Neutralized:** If Proxy A wakes from pause prior to termination, its attempted socket write is physically dropped at the host eBPF/FORWARD boundary or rejected with broken pipe / connection reset (TCP RST). Downstream HTTP 401 is NOT relied upon as a stale-process barrier because existing authenticated keep-alive/HTTP2 connections or previously accepted requests bypass credential checks. Physical network isolation or verified process termination is the sole authoritative barrier that prevents packets from reaching the target. Zero duplicate mutations reach the target.

- **Class 3 Requests:** **Never blindly retry.** Any Class 3 request found in `TRANSMISSION_AUTHORIZED` or `TRANSMITTED_AMBIGUOUS` strictly blocks new token registration. Phase 2 Independent Verification is dispatched to query external ground truth. If anomalous or duplicate, quarantine in `MANUAL_INTERVENTION_REQUIRED`. Automated compensation is strictly prohibited.
- **Class 1 and Class 2 Requests:** Retry only under verified endpoint contract. Class 1 resubmits with stable `operation_id` as `Idempotency-Key`. Class 2 resubmits with precondition (`If-Match`).
- **Replacement Proxy Reconciliation Procedure (`ReconcileUnfinishedJournalEntries`):**
  When a replacement proxy instance boots or takes over an action:
  1. Scans `execution.action_dispatch_gates` joined with `execution.egress_journal`:
     ```sql
     SELECT g.action_id, g.gate_state, g.active_journal_id, g.heartbeat_expires_at
     FROM execution.action_dispatch_gates g
     WHERE g.gate_state IN ('AUTHORIZED', 'CONNECTING', 'TRANSMISSION_AUTHORIZED')
       AND g.heartbeat_expires_at < clock_timestamp()
     FOR UPDATE;
     ```
  2. For `AUTHORIZED` / `CONNECTING`: Transmission has not started. Updates `gate_state = 'CANCELLED'`, updates journal to `CANCELLED`. Informs worker that slot was reset; worker may re-admit.
  3. For `TRANSMISSION_AUTHORIZED`: Authorization committed in WAL; transmission may have started. Updates `gate_state = 'TRANSMITTED_AMBIGUOUS'`, updates journal to `TRANSMITTED_AMBIGUOUS`. Signals Temporal workflow to transition action to `INDETERMINATE`.
  4. **Positive Isolation & Target Reconciliation Sequence:**
     - Initiates positive execution-environment isolation against `g.active_proxy_id` (process kill or eBPF/FORWARD network cutoff + conntrack flush, dynamic credential revocation).
     - Verifies isolation completion. If isolation fails, retains quarantine in `MANUAL_INTERVENTION_REQUIRED`.
     - Initiates Phase 2 Independent Verification probe to discover target ground truth.
     - Gate is released ONLY if Proxy A is positively isolated AND target state is reconciled.
  5. No new dispatch admission or fence advancement for that `action_id` is granted until both isolation and reconciliation complete.

---

#### 2.2.5 The Unavoidable In-Flight Boundary: Three Discrete Lifecycle Categories

PROOFRAIL formally partitions all outbound mutations into three discrete operational states:

| In-Flight Category | Operational Lifecycle State | Physical Network Status | Dispatch Proxy Guarantee & Handling |
| :--- | :--- | :--- | :--- |
| **Category A: Pre-Admission** | Request received by proxy; admission check in progress. | Zero bytes transmitted to target. | **Deterministic Rejection.** Proxy compares `ticket.fencing_token` against authoritative fence in `TX_ADMIT`. If mismatched, returns `HTTP 409 Conflict`. External system completely untouched. |
| **Category B: Admitted but Not Forwarded** | Request admitted (`ADMITTED`, `AUTHORIZED`, `CONNECTING`); waiting in connection pool, queue, or TLS handshake. | Zero bytes transmitted to target. | **Deterministic Invalidation & Cancellation.** Invalidation watcher, fence advancement (`TX_REGISTER_FENCE`), or `TX_START_TRANSMISSION` detects token advancement. Proxy revokes gate (`CANCELLED`), closes sockets, updates journal to `CANCELLED`, and returns `HTTP 410 Gone`. External system completely untouched. |
| **Category C: Forwarded to Target** | `TX_START_TRANSMISSION` committed (`TRANSMISSION_AUTHORIZED`); TCP packets may be flushed to public internet (`TRANSMITTED_AMBIGUOUS`). | External target is actively receiving or processing mutation. | **Ambiguous Outcome Boundary.** Mutation cannot reliably be recalled. If worker crashes, socket drops, or timeout occurs, outcome is indeterminate. **Requires Phase 2 out-of-band reconciliation and quarantine.** |

> [!CAUTION]
> **Category C Guarantees: Universal Exactly-Once Is Impossible Across Non-Cooperating External APIs.**
> Once request bytes leave the egress proxy socket toward a non-cooperating external target, internal database state cannot undo the network transmission. PROOFRAIL guarantees that Category A and B will NEVER execute on stale tokens, and guarantees that Category C will NEVER silently succeed without independent verification and quarantine.

---

#### 2.2.6 Target Capability Taxonomy: Class 1, Class 2, and Class 3

| Target Capability Class | Description & Real-World Examples | Outbound Safety Mechanism | Duplicate Mutation Behavior | Failure / Recovery Handling |
| :--- | :--- | :--- | :--- | :--- |
| **Class 1: Native Idempotency Key Targets** | APIs providing native deduplication engines keyed by a client-supplied token (e.g., Stripe `/v1/charges`, modern payment gateways). | PROOFRAIL passes the single authoritative, persisted UUIDv7 `operation_id` as the downstream idempotency key across all attempts and workers. | **Zero Duplicate Execution.** Target recognizes identical `operation_id`, returns cached response of the first execution, and prevents duplicate processing. | Worker B succeeds. If Worker A transmits request, target returns identical response. Worker A's TX 3 is rejected by database fencing. Action verified cleanly. |
| **Class 2: Native Versioned / Precondition Targets** | Systems supporting conditional write predicates or entity version tags (e.g., AWS S3 `If-Match: ETag`, DynamoDB `ConditionExpression`). | PROOFRAIL propagates the expected resource version/generation captured during pre-flight discovery. | **Zero Duplicate Execution.** Worker B mutates resource and increments version. Worker A's stale write arrives with outdated version precondition. | Target natively rejects Worker A with `HTTP 412 Precondition Failed` or `ConditionalCheckFailedException`. Worker A records failed attempt. Clean execution verified. |
| **Class 3: Non-Cooperating / Non-Idempotent Targets** | Legacy enterprise endpoints lacking idempotency keys, version precondition checks, or atomic write semantics (e.g., plain REST webhooks, legacy ERPs). | Controlled Egress Proxy: mTLS, dispatch tickets, per-action admission slots, queued request invalidation, and fail-closed egress. | **Duplicate Execution Possible in Category C.** If a Category C request severs or stalls, target may have executed mutation. | Database fencing stops Worker A's TX 3. Phase 2 verification detects anomaly $\to$ `MANUAL_INTERVENTION_REQUIRED` (quarantined). Auto-rollback strictly forbidden. |

---

#### 2.2.7 Endpoint-Specific Provider Capability Declarations

> [!IMPORTANT]
> **Strict Adapter Rule: Provider-Wide Idempotency Classifications Are Prohibited.**
> An adapter must NEVER declare an entire provider as supporting native idempotency. Capabilities must be declared **per endpoint route**, verified by integration test evidence or vendor API documentation.

Every Class 1 and Class 2 adapter must register an **Endpoint Capability Declaration** conforming to this canonical schema:

```json
{
  "provider_id": "stripe",
  "endpoint_pattern": "POST /v1/charges",
  "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
  "idempotency_key_header": "Idempotency-Key",
  "idempotency_scope": "PER_ACCOUNT",
  "idempotency_retention_hours": 24,
  "payload_mismatch_behavior": "REJECT_WITH_HTTP_400_MISMATCH",
  "concurrent_duplicate_behavior": "SERVER_SIDE_QUEUE_OR_HTTP_409",
  "response_replay_semantics": "EXACT_PAYLOAD_REPLAY_WITH_ORIGINAL_HEADERS",
  "conditional_write_semantics": null,
  "verification_evidence_ref": "https://docs.stripe.com/api/idempotent_requests"
}
```

```json
{
  "provider_id": "aws_s3",
  "endpoint_pattern": "PUT /{bucket}/{key}",
  "capability_class": "CLASS_2_CONDITIONAL_PRECONDITION",
  "idempotency_key_header": null,
  "idempotency_scope": null,
  "idempotency_retention_hours": null,
  "payload_mismatch_behavior": null,
  "concurrent_duplicate_behavior": null,
  "response_replay_semantics": null,
  "conditional_write_semantics": {
    "mechanism": "HTTP_IF_MATCH_HEADER",
    "precondition_header": "If-Match",
    "stale_rejection_status": 412,
    "version_attribute": "ETag"
  },
  "verification_evidence_ref": "https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html"
}
```

If an endpoint within a provider does not support native idempotency keys or version preconditions (e.g., Stripe `/v1/webhook_endpoints` or custom webhooks), that endpoint is explicitly registered as **`CLASS_3_NON_COOPERATING`**, subjecting it to the Controlled Egress Proxy linearization and quarantine protocols.

---

#### 2.2.8 Ambiguous Outcome & Duplicate Handling for Category C on Class 3 Targets

When a network failure, worker timeout, or proxy crash occurs while an outbound mutation is in **Category C** against a Class 3 target:
1. **Target Side State:** The external legacy system may have committed, partially committed, or rejected the mutation.
2. **PROOFRAIL Internal State:** The worker receives an ambiguous network error (`EgressAmbiguousOutcomeError`). Worker A attempts TX 3 to record `MUTATION_APPLIED`, but TX 3's explicit fencing lock (`SELECT ... FOR SHARE`) reads `current_token = 11 != 10`, raises `StaleFencingTokenError`, and aborts (`ROLLBACK`). Worker A cannot record success.
3. **Phase 2 Out-of-Band State Discovery:** PROOFRAIL transitions the action to `INDETERMINATE` and dispatches its independent verification probe. The probe queries authoritative external ground truth (e.g., querying external transaction logs, resource counts, or balance states).
4. **Anomaly Detection:** If the probe observes that the target state does not match the single expected outcome assertion (e.g., balance decremented twice, counter advanced by 2, or duplicate records exist), the engine marks the verification outcome as **`VERIFICATION_FAILED`**.
5. **Mandatory Quarantine (`MANUAL_INTERVENTION_REQUIRED`):** The action is immediately placed in `MANUAL_INTERVENTION_REQUIRED` (quarantined).
6. **Strict Prohibition of Automated Compensation:** 
   > [!CAUTION]
   > **Automated compensation is strictly forbidden on Category C duplicate anomalies.**
   > Issuing an automated inverse operation (e.g., issuing an automated refund or deletion saga) against an unknown duplicate state can cause double refunds, reverse legitimate mutations, or cause irreversible accounting corruption. An authenticated human operator must inspect the target system and execute authorized quarantine exit protocols (`OPERATOR_RECONCILE_MANUAL` or `OPERATOR_COMPENSATE`).

---

## 3. Formal State Machine Invariants & Non-Overlapping Transitions

| State Name | State Category | Preconditions & Entry Trigger | Allowed Transitions | Invariant Guarantee |
| :--- | :---: | :--- | :--- | :--- |
| **`MUTATION_APPLIED`** | Transient | External target returned HTTP 2xx to Phase 1 call. Mutation is presumed delivered but unverified. | $\to$ `VERIFYING` | External API accepted request; ground truth not yet confirmed. |
| **`INDETERMINATE`** | Transient | Network socket severed, timeout reached, or HTTP 502/504 received during Phase 1 call. | $\to$ `VERIFYING` | It is unknown whether target system processed mutation. Blind retries strictly forbidden. |
| **`VERIFYING`** | Transient | Phase 2 probe actively polling or querying external ground-truth state. | $\to$ `VERIFIED_SUCCESS`<br>$\to$ `VERIFICATION_FAILED`<br>$\to$ `VERIFICATION_TIMED_OUT` | Out-of-band read queries in flight. Maximum duration bounded by `probe_timeout_seconds`. |
| **`VERIFIED_SUCCESS`** | **Terminal** | Independent Phase 2 probe confirmed target state matches expected outcome assertion. | *Terminal (None)* | Authoritative ground truth confirmed. Evidence row staged and sealed. |
| **`VERIFICATION_FAILED`**| **Terminal (Mismatch)** | Phase 2 probe completed and proved target state does NOT match assertion (e.g. balance unchanged). | $\to$ `RECOVERING`<br>$\to$ `MANUAL_INTERVENTION_REQUIRED` | External state mismatch confirmed deterministically. Initiates 3-tier compensation or quarantine. |
| **`VERIFICATION_TIMED_OUT`**| **Terminal (Timeout)** | Polling window expired without positive confirmation or definitive rejection. | $\to$ `MANUAL_INTERVENTION_REQUIRED` | Inconclusive outcome. **Must NOT trigger automatic compensation.** Quarantines resource. |
| **`RECOVERING`** | Transient | Compensating saga or inverse transaction actively executing against target. | $\to$ `RECONCILED`<br>$\to$ `MANUAL_INTERVENTION_REQUIRED` | Automated rollback in progress under idempotent backoff policies. |
| **`RECONCILED`** | **Terminal** | Compensating transaction succeeded or manual audit resolution completed. | *Terminal (None)* | Failure safely contained and neutralized. Evidence sealed with compensation details. |
| **`MANUAL_INTERVENTION_REQUIRED`**| **Suspended / Quarantined (Non-Terminal)**| Verification timed out, destructive action quarantined by policy, or compensation failed. | $\to$ `VERIFIED_SUCCESS` *(reverify)*<br>$\to$ `RECOVERING` *(compensate)*<br>$\to$ `RECONCILED` *(manual fix)* | Resource locked; automated actions halted; ordinary workers blocked; requires human on-call resolution. |

---

## 4. Authorized Quarantine Exit Protocol (`MANUAL_INTERVENTION_REQUIRED`)

An action quarantined in `MANUAL_INTERVENTION_REQUIRED` cannot be automatically resumed by background workers. Only an authenticated human operator with role `admin` or `security_lead` can execute one of three authorized exit transitions:

```mermaid
flowchart LR
    Quarantine["MANUAL_INTERVENTION_REQUIRED\n(Suspended / Quarantined Action)"] --> OpChoice{"Authorized Operator Action"}
    
    OpChoice -->|OPERATOR_REVERIFY| Reverify["Re-trigger Verification Probe\n(Eventual consistency resolved?)"]
    Reverify -->|Confirmed| Success["VERIFIED_SUCCESS"]
    Reverify -->|Still Mismatched| Fail["VERIFICATION_FAILED"]
    
    OpChoice -->|OPERATOR_COMPENSATE| Comp["Authorize Rollback Saga\n(Human verifies mutation failed)"]
    Comp --> Recovering["RECOVERING"] --> Reconciled["RECONCILED"]
    
    OpChoice -->|OPERATOR_RECONCILE_MANUAL| ManualFix["Fix State Out-of-Band\nRecord Signed Administrative Note"]
    ManualFix --> Reconciled
```
