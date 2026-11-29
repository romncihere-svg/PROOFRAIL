# PROOFRAIL — Testing Strategy & Fault-Injection Laboratory

## 1. Testing Philosophy & Test Pyramid

In an AI action verification and safety platform, software testing is not merely a quality check—it is a safety proof. PROOFRAIL employs a multi-layered testing strategy designed to stress concurrency limits, network failure conditions, and agent non-determinism.

```
                  ┌────────────────────────┐
                  │   Chaos & Fault-Lab    │ (Phantom successes, network drops, worker SIGKILL)
                  ├────────────────────────┤
                  │  End-to-End Workflows  │ (Full agent loop -> Temporal -> Mock target -> Evidence)
                  ├────────────────────────┤
                  │ Temporal Replay Tests  │ (Deterministic workflow history replay)
                  ├────────────────────────┤
                  │   Integration Tests    │ (FastAPI + Test PostgreSQL + Testcontainers Redis)
                  ├────────────────────────┤
                  │      Unit Tests        │ (CEL rules, BLAKE3-MAC, schema validation, JCS)
                  └────────────────────────┘
```

---

## 2. Test Layer Specifications

### 2.1 Layer 1: Unit Testing (`tests/unit/`)
- `test_canonicalization.py`: Tests RFC 8785 JSON canonicalization against edge-case JSON documents.
- `test_blake3_mac_chaining.py`: Verifies mathematical correctness of the keyed BLAKE3-MAC hash-chain function ($H_i = \text{BLAKE3-MAC}(K, H_{i-1} \,\|\, ...)$).
- `test_policy_engine.py`: Unit tests for CEL expression parsing, variable binding, risk score calculations.
- `test_assertion_predicates.py`: Tests evaluation of all comparison operators (`EQUALS`, `GREATER_OR_EQUAL`, `CONTAINS`, `JSON_SCHEMA_MATCH`) against diverse mock payloads.
- `test_fail_closed_redaction.py`: Feeds corrupted/unparseable payloads to the PII redactor; asserts payload is replaced with `REDACTION_FAILED_PAYLOAD_QUARANTINED` and never leaks unredacted text into JSONB.
- **Execution Target:** Sub-second execution (<5 seconds for entire unit suite) via `pytest -m unit`.

### 2.2 Layer 2: Integration Testing (`tests/integration/`)
- `test_idempotency_concurrency.py`: Fires 50 parallel requests with the same idempotency key; verifies exactly one executes while 49 receive `HTTP 409 Conflict`.
- `test_concurrent_invocation_conflicts.py`: Blasts 50 parallel requests with identical `invocation_id` and identical payload; asserts exactly one creates the action record and approval request; 49 receive `HTTP 409 Conflict`.
- `test_invocation_payload_mismatch.py`: Submits proposal with `invocation_id` and payload A; submits second proposal with identical `invocation_id` and payload B; asserts second request is rejected with `HTTP 409 Conflict` (`IDEMPOTENCY_PAYLOAD_MISMATCH`).
- `test_idempotency_replay.py`: Submits an identical request after execution is terminal; verifies response is `HTTP 200 OK` (for success) or preserves original terminal status (e.g., `HTTP 403 Forbidden` for policy rejection, `HTTP 502 Bad Gateway` for verification failure) with header `Idempotency-Replayed: true` and no duplicate mutations occur.
- `test_pending_approval_retry.py`: Retries an action while in `PENDING_APPROVAL`; verifies response is `HTTP 409 Conflict` (with `Retry-After: 5`) and exactly ONE approval request exists in the database.
- `test_transactional_counter_fencing.py`: Executes concurrent token acquisition against `execution.fencing_coordination` across 50 database connections; asserts uniqueness, strict monotonic increase, no counter regression under synchronous failover, and strict rejection of stale tokens. Does NOT require committed tokens to be contiguous.
- `test_committed_but_unused_fencing_tokens.py`: Simulates worker crash immediately after committing token $T$ from `execution.fencing_coordination` before updating `execution.actions`. Worker B acquires token $T+1$; asserts non-contiguous token usage is accepted, Worker B commits successfully, and if crashed Worker A wakes, its conditional SQL is rejected.

#### Two-Connection Real-Transaction Integration Concurrency Suite (`tests/integration/concurrency/`)
*Mandatory Rule:* Concurrency correctness must be verified using **two independent PostgreSQL connection sessions (`conn_a`, `conn_b`) executing actual transactions**. Mocked SQL or sequential unit tests are strictly prohibited as proof of concurrency.

- **Test A (`test_fencing_lock_mutual_exclusion.py`):**
  - Session A opens transaction, executes `SELECT current_token FROM execution.fencing_coordination WHERE counter_name = 'action:' || :id FOR SHARE`. Lock is held.
  - Session B opens transaction, attempts to register newer token via `INSERT ... ON CONFLICT DO UPDATE` (`FOR UPDATE` lock).
  - Asserts Session B blocks (`pg_stat_activity` wait_event `Lock:tuple`).
  - Session A executes protected mutation and commits.
  - Asserts Session B immediately unblocks and completes registration.
- **Test B (`test_fencing_newer_token_fails_stale_mutation.py`):**
  - Session B registers newer token $T+1 = 11$ in `action:X` and commits TX 1.
  - Session A (holding stale token $T = 10$) opens transaction, executes `SELECT current_token ... FOR SHARE`.
  - Session A reads `current_token = 11 != 10`.
  - Asserts Session A executes `ROLLBACK;` and raises `StaleFencingTokenError(10, 11)`.
  - Asserts database state remains untouched.
- **Test C (`test_tx1_to_tx2_race_rejection.py` - The TX1-to-TX2 Race Elimination):**
  - Session A executes TX 1: acquires token 10 and registers `action:X` $\to 10$. Commits TX 1.
  - Session B executes TX 1: acquires token 11 and registers `action:X` $\to 11$. Commits TX 1.
  - Session A attempts TX 2 (`EXECUTING`): executes `SELECT current_token ... FOR SHARE`.
  - Asserts Session A reads `current_token = 11`, compares `11 != 10`, executes `ROLLBACK;`, and raises `StaleFencingTokenError`.
  - Asserts Session A NEVER transitions `actions.status` to `EXECUTING` and NEVER calls the external dispatch routine.
- **Test D (`test_worker_crash_lock_release.py`):**
  - Session A opens transaction and acquires `FOR SHARE` on `action:X`.
  - Session B attempts registration with `FOR UPDATE` and blocks.
  - Simulates abrupt Worker A crash: drops Session A's TCP connection (`conn_a.close()` / `pg_terminate_backend`).
  - Asserts PostgreSQL rolls back Session A's uncommitted transaction and automatically releases all row locks.
  - Asserts Session B unblocks, acquires lock, commits token, and proceeds cleanly without deadlock or manual intervention.
- **Test E (`test_all_mutation_paths_explicit_locking.py`):**
  - Validates that every protected mutation path (TX 2 `EXECUTING`, TX 3 `MUTATION_APPLIED`, TX 3b `INDETERMINATE`, TX 4 `VERIFYING`, TX 5 terminal outcomes, `action_attempts` inserts, and `reconciliation_jobs` inserts) executes the identical 4-step row-locking protocol:
    1. `SELECT ... FOR SHARE`
    2. Token equality check
    3. Mutation execution
    4. Rowcount validation (`ROWCOUNT == 1`) and commit.
  - Asserts that attempting any mutation with an outdated token fails cleanly across all 7 paths.
- **Test F (`test_post_commit_dispatch_race_by_target_class.py` - Post-Commit Dispatch Race Suite):**
  - Concrete two-connection integration test reproducing the exact post-commit dispatch race:
    1. Worker A acquires token 10 in TX 1.
    2. Worker A validates active fence and commits TX 2 (`EXECUTING`). All PostgreSQL row locks are released.
    3. Worker A is paused via synchronization hook immediately before outbound HTTP dispatch.
    4. Worker B acquires token 11 in TX 1, validates active fence, commits TX 2 (`EXECUTING`), and dispatches its outbound mutation to `proofrail-mock-target`.
    5. Worker A is un-paused and attempts its stale outbound dispatch.
  - Verifies behavior across all three target capability classes:
    - **Class 1 (Native Idempotency Key):** Worker A and B send identical authoritative UUIDv7 `operation_id`. Target deduplicates, executes mutation once, and returns cached response. Worker A's TX 3 is rejected by internal database fencing (`StaleFencingTokenError`). Phase 2 verifies success.
    - **Class 2 (Conditional Preconditions):** Worker B's mutation increments version/ETag. Worker A transmits stale precondition. Target natively rejects Worker A with `HTTP 412 Precondition Failed`. Zero duplicate mutation applied.
    - **Class 3 (Non-Cooperating Legacy Target):** Target executes duplicate mutation. Worker A attempts TX 3; database fencing rejects it with `StaleFencingTokenError` (`11 != 10`). Phase 2 verification detects external state anomaly (e.g. duplicate balance decrement), transitions action to `INDETERMINATE` $\to$ `VERIFICATION_FAILED` $\to$ `MANUAL_INTERVENTION_REQUIRED` (quarantined), and asserts no compensating sagas are scheduled.

#### Controlled Egress Proxy & Durable Dispatch Gate Integration Suite (`tests/integration/egress/`)
*Mandatory Rule:* The egress integration suite verifies the durable per-action dispatch gate (`execution.action_dispatch_gates`), the standardized transmission sequence (`TX_AUTHORIZE_GATE` $\to$ `CONNECTING` $\to$ `TX_START_TRANSMISSION` $\to$ socket write), positive proxy execution-environment isolation, and universal proxy routing across all target classes. Concurrency correctness must be verified using independent PostgreSQL connection sessions (`conn_a`, `conn_b`) and a network fault-injection target (`proofrail-mock-target`).

- **Test 1 (`test_standardized_socket_connection_and_pause_before_tx_start.py` - Standardized Socket Ordering & Pre-Transmission Cancellation):**
  - Worker A submits dispatch request for token 10.
  - Proxy executes `TX_AUTHORIZE_GATE`, acquiring gate in `AUTHORIZED` with 10-second heartbeat lease (`heartbeat_expires_at`), and commits.
  - Step 2: Proxy establishes TCP/TLS connection to target (`CONNECTING`). Socket is open; **zero HTTP payload bytes** are sent.
  - Proxy is paused before executing `TX_START_TRANSMISSION`.
  - Worker B arrives with token 11 and commits `TX_REGISTER_FENCE`, locking gate under `FOR UPDATE` and updating `gate_state = 'CANCELLED'`.
  - Proxy A un-pauses and executes `TX_START_TRANSMISSION`: detects `gate_state = 'CANCELLED'`, rolls back, raises `DispatchGateRevokedError`, and closes TCP socket.
  - Asserts target access logs confirm **zero HTTP request bytes** were received.

- **Test 2 (`test_fence_advancement_during_authorization_pause.py` - Fence Advancement Racing During Pause):**
  - Setup: Worker A is paused in `AUTHORIZED` state with token 10 before socket writes occur.
  - Worker B arrives with token 11 and attempts fence advancement via `TX_REGISTER_FENCE`.
  - In `TX_REGISTER_FENCE`, Worker B locks the dispatch gate via `SELECT ... FOR UPDATE`.
  - Worker B observes `gate_state = 'AUTHORIZED'` with token 10.
  - Worker B revokes Worker A's authorization: executes `UPDATE execution.action_dispatch_gates SET gate_state = 'CANCELLED', current_token = 11, updated_at = NOW() WHERE action_id = :id` and commits.
  - Worker A is un-paused and attempts to proceed with transmission: it invokes `TX_START_TRANSMISSION` strictly prior to opening the target socket or sending bytes.
  - In `TX_START_TRANSMISSION`, Worker A locks the gate row and inspects `gate_state`.
  - Asserts Worker A reads `gate_state = 'CANCELLED'` and `current_token = 11 != 10`.
  - Asserts Worker A rolls back, raises `DispatchGateRevokedError(expected=10, found=11)`, and aborts immediately without sending bytes.
  - Asserts `proofrail-mock-target` access logs prove **zero bytes and zero packets** were received.

- **Test 3 (`test_proxy_crash_holding_dispatch_gate.py` - Proxy Crash Holding Durable Dispatch Gate in AUTHORIZED):**
  - Proxy 1 executes `TX_AUTHORIZE_GATE`, transitions gate to `AUTHORIZED` (with 10-second heartbeat lease `heartbeat_expires_at`), and commits.
  - Proxy 1 process is abruptly terminated via `SIGKILL` without releasing the gate or opening the socket.
  - Test verifies gate remains safely locked in `AUTHORIZED` until `heartbeat_expires_at` is reached.
  - Test advances clock past the 10-second heartbeat lease expiration.
  - Replacement Proxy 2 inspects gate: detects `gate_state = 'AUTHORIZED'` with `heartbeat_expires_at < NOW()`.
  - Asserts gate reaper cleans up the dead proxy lease, safely resetting gate to `IDLE` or admitting a retried worker request without double-execution or orphaned lock starvation.

- **Test 4 (`test_recovery_of_authorized_not_transmitted_request.py` - Recovery of Authorized Not-Transmitted Request):**
  - Simulates proxy pod crash after `TX_AUTHORIZE_GATE` commits but before `TX_START_TRANSMISSION`.
  - The worker receives a connection drop from Proxy 1 and retries dispatch to surviving Proxy 2 with the same token 10.
  - Proxy 2 verifies that `TX_START_TRANSMISSION` was never executed and `execution.egress_journal` has no transmission entry.
  - Proxy 2 reclaims the expired gate lease via conditional SQL (`WHERE action_id = :id AND (heartbeat_expires_at < NOW() OR owner_pod_id = :dead_pod)`), re-authorizes the request, and proceeds cleanly.
  - Asserts exactly one transmission occurs downstream.

- **Test 5 (`test_fence_advancement_blocked_after_transmission_authorized.py` - Fence Advancement Blocked After Transmission Authorization):**
  - Proxy executes `TX_AUTHORIZE_GATE` and completes TCP/TLS handshake with `proofrail-mock-target`.
  - Proxy commits `TX_START_TRANSMISSION` (Event 1: Durable Transmission Authorization Commit), transitioning gate to `TRANSMISSION_AUTHORIZED` and creating journal record.
  - Proxy begins writing request bytes to socket (Event 2: Local Socket Write).
  - Concurrently, Worker B attempts to register newer fencing token 11 via `TX_REGISTER_FENCE`.
  - Worker B acquires `FOR UPDATE` on `execution.action_dispatch_gates` and inspects `gate_state`.
  - Worker B discovers `gate_state = 'TRANSMISSION_AUTHORIZED'`.
  - Asserts Worker B's transaction immediately executes `ROLLBACK;` and raises `ActiveTransmissionInProgressError(action_id, token=10)`.
  - Asserts token 11 is **strictly blocked from becoming active** while transmission is authorized or on the wire, preventing split-brain concurrent operations.

- **Test 6 (`test_ambiguous_request_blocks_subsequent_mutation.py` - Ambiguous Request Blocks Subsequent Mutations):**
  - Proxy transmits HTTP POST request to target; target severs TCP connection before returning headers (or times out past 30s).
  - Proxy commits `TX_RELEASE_GATE` transitioning gate to `TRANSMITTED_AMBIGUOUS` and journal status to `AMBIGUOUS`.
  - Worker A reports `EgressAmbiguousOutcomeError` to Temporal workflow; action transitions to `INDETERMINATE`.
  - Temporal activity retry or subsequent worker attempts to initiate a new mutation or register a new fencing token for that action.
  - Asserts `TX_AUTHORIZE_GATE` and `TX_REGISTER_FENCE` reject the operation with `ActionQuarantinedAmbiguousError`.
  - Asserts no further mutation or token advancement is permitted for this action until explicit reconciliation or authorized operator resolution.

- **Test 7A (`test_live_proxy_network_isolation_and_quarantine.py` - Test A: Live Process Network Isolation & Mandatory Evidence Collection):**
  - **Phase 1: Pause with Live Process:**
    - Proxy A executes `TX_START_TRANSMISSION`, durably committing `gate_state = 'TRANSMISSION_AUTHORIZED'` in PostgreSQL WAL.
    - Proxy A is paused using `SIGSTOP` before writing its first HTTP socket byte.
    - **Proxy A process is kept alive in memory** (PID active, socket descriptors open).
    - Clock advances past 10s `heartbeat_expires_at`. Proxy B detects lease expiration and transitions gate to `TRANSMITTED_AMBIGUOUS`. Action enters `INDETERMINATE`.
  - **Phase 2: Target Probe & Pre-Isolation Release Prevention:**
    - Phase 2 Independent Verification probe queries `proofrail-mock-target` out-of-band: target confirms state is **completely unchanged** (zero mutations applied).
    - Attempt to release gate to `IDLE` based solely on unchanged target state is **strictly rejected** with `ProxyNetworkEnvironmentNotIsolatedError`.
  - **Phase 3: Collection of Mandatory Evidence Bundle:**
    - Test procedure explicitly enforces and verifies all four mandatory gate-release conditions:
      1. *Condition 1 (Network Isolation Evidence):* Applies eBPF endpoint quarantine (`cilium endpoint config <cep_id> DropAll=true`) and host `FORWARD` drop rule bound to Pod UID & CEP ID; flushes conntrack entries (`conntrack -D -s <proxy_a_ip>`); injects TCP RST (`ss -K`); asserts boundary drop metric incremented (> 0).
      2. *Condition 2 (Credential Containment Evidence):* Calls Vault to revoke the dynamic credential lease associated with `:journal_id`.
      3. *Condition 3 (Target Reconciliation Evidence):* Phase 2 probe confirms target state remains 100% unmutated.
      4. *Condition 4 (Authorization Evidence):* Reconciler executes `TX_RELEASE_GATE(status='IDLE')` under `FOR UPDATE` lock.
  - **Phase 4: Gate Release & Subsequent Clean Dispatch:**
    - Reconciler confirms the 4-part evidence bundle is complete; gate transitions to `IDLE`.
    - Proxy B dispatches retried mutation with token 11 to mock target. Target executes mutation cleanly.
  - **Phase 5: Resumed Live Process Neutralized:**
    - Proxy A is un-paused using `SIGCONT` (process is alive!) and attempts to flush its buffered socket write.
    - Asserts packet drop at host eBPF/FORWARD boundary or socket reset (`EPIPE` / `ECONNRESET`); zero bytes reach target.
    - Asserts target access logs confirm **zero duplicate mutations**.

- **Test 7B (`test_hard_proxy_process_termination.py` - Test B: Hard Process Termination & Mandatory Evidence Collection):**
  - **Phase 1: Pause & Expiry:**
    - Proxy A executes `TX_START_TRANSMISSION`, committing `gate_state = 'TRANSMISSION_AUTHORIZED'`.
    - Proxy A is paused using `SIGSTOP`.
    - Clock advances past 10s `heartbeat_expires_at`. Proxy B marks gate `TRANSMITTED_AMBIGUOUS`.
  - **Phase 2: Hard Process Termination & Evidence Collection:**
    - Orchestrator issues hard kill: `SIGKILL` / `kubectl delete pod <proxy_a> --grace-period=0 --force`.
    - Test procedure explicitly enforces and verifies all four mandatory gate-release conditions:
      1. *Condition 1 (Hard Termination Evidence):* Asserts PID disappearance (`kill -0 <pid>` returns `ESRCH`), container cgroup destruction (`/sys/fs/cgroup/...` removed), and Kubelet pod status `Terminated` (exit code 137).
      2. *Condition 2 (Credential Containment Evidence):* Calls Vault to revoke dynamic credential lease associated with `:journal_id`.
      3. *Condition 3 (Target Reconciliation Evidence):* Phase 2 probe confirms target state remains 100% unmutated.
      4. *Condition 4 (Authorization Evidence):* Reconciler executes `TX_RELEASE_GATE(status='IDLE')` under `FOR UPDATE` lock.
  - **Phase 3: Gate Release & Subsequent Clean Dispatch:**
    - Gate transitions to `IDLE` only after all 4 mandatory evidence items are verified.
    - Proxy B dispatches retried mutation cleanly.
    - **No SIGCONT is attempted** (Proxy A is verified dead; process does not exist).

- **Test 8 (`test_universal_proxy_routing_enforcement.py` - Universal Proxy Routing Enforcement):**
  - Verifies architectural invariant DEC-17 across all target capability classes:
    - Submits Class 1 mutation (native idempotency header).
    - Submits Class 2 mutation (conditional versioning precondition).
    - Submits Class 3 mutation (non-cooperating legacy target).
  - Asserts 100% of outbound requests across all three classes route through `proofrail-egress-proxy`.
  - Asserts worker pod attempting direct TCP egress (`curl https://target-api.com` or direct socket creation from Temporal worker) is blocked with connection timeout / rejected by Kubernetes NetworkPolicy (`0.0.0.0/0` DENY).

#### Crypto-Shredding Verification: Simulated vs. Actual Backup Destruction
PROOFRAIL strictly distinguishes CI-simulated backup tests from actual physical backup destruction audits:
- **Test Layer 1: Simulated Backup Retention Test (`test_simulated_backup_retention.py` - CI Suite):**
  - Fast, virtual-clock automated test running in CI.
  - Ingests Actions 1 and 2; verifies Vault key deletion and S3 object deletion; verifies Stage 1 receipt (`ACTIVE_SYSTEM_ERASURE_COMPLETE`, `historical_backups_purged: false`).
  - Advances virtual/mock clock by 14 days; verifies receipt transitions to Stage 2 (`PERMANENT_CRYPTOGRAPHIC_DESTRUCTION`, `historical_backups_purged: true`).
- **Test Layer 2: Actual Vault Raft & S3 Backup Destruction Verification (`test_actual_backup_destruction_audit.py` - Staging / DR Suite):**
  - Validates physical backup destruction in an integrated staging environment:
    1. Triggers real Vault Raft snapshot creation (`vault operator raft snapshot save`).
    2. Executes per-record key deletion in Vault Transit.
    3. Advances AWS/Cloud backup retention policy and executes scheduled snapshot pruning.
    4. Downloads physical Vault Raft snapshots and S3 backup archives after the 14-day retention window.
    5. Unpacks and inspects snapshot catalog files: asserts that `transit/keys/rec-{tenant_id}-{action_id}` is physically absent from the storage engine.
    6. Verifies that ephemeral S3 buckets have permanently deleted all object versions via lifecycle rules with zero remaining version markers.
- `test_rls_tenant_isolation.py`: Asserts that queries executed under Tenant A's connection cannot read, insert, or modify Tenant B's actions, approvals, vault keys, or evidence records.
- `test_evidence_trigger_immutability.py`: Attempts direct SQL `UPDATE` and `DELETE` queries on `evidence.evidence_records`; asserts that PostgreSQL triggers raise unhandled exceptions and abort transactions.

### 2.3 Layer 3: Temporal Workflow & Replay Testing (`tests/workflows/`)
- `test_activity_stable_operation_id.py`: Simulates a worker failure on Attempt 1; asserts Attempt 2 re-uses the exact same `operation_id` downstream, preventing duplicate external charges.
- `test_approval_workflow.py`: Launches `ActionExecutionWorkflow`, verifies suspension at `PENDING_APPROVAL`, advances simulated time, delivers `approval_received` signal, and asserts progression to execution.
- `test_approval_timeout.py`: Launches workflow, advances simulated virtual time past deadline, asserts clean transition to `APPROVAL_TIMED_OUT` without executing external targets.
- `test_verification_timeout_no_compensation.py`: Simulates verification polling expiration; asserts action transitions to `VERIFICATION_TIMED_OUT` $\to$ `MANUAL_INTERVENTION_REQUIRED` and does **NOT** dispatch compensating sagas.
- `test_quarantine_worker_block.py`: Asserts that when an action enters `MANUAL_INTERVENTION_REQUIRED` (non-terminal suspended state), background execution and verification workers cannot resume it; the Temporal workflow remains suspended in `workflow.wait_condition` awaiting an operator signal, and any unauthorized worker update fails with 403 / conditional SQL failure.
- `test_workflow_replay.py`: Takes recorded production event histories and replays them against current workflow code using `Replayer`. Any non-deterministic code modification fails the test immediately.

---

## 3. The Fault-Injection & Chaos Laboratory (`tests/chaos/`)

The Chaos Laboratory uses a dedicated programmable mock server (`proofrail-mock-target`) to inject real-world distributed systems faults.

```
┌────────────────────────────────────────────────────────────────────────┐
│                      MOCK TARGET FAULT INJECTOR                        │
├────────────────────────────────┬───────────────────────────────────────┤
│ Fault Scenario                 │ Injected Behavior                     │
├────────────────────────────────┼───────────────────────────────────────┤
│ 1. Phantom Success             │ Mutation API returns HTTP 200 OK, but │
│                                │ state query returns unchanged state.  │
├────────────────────────────────┼───────────────────────────────────────┤
│ 2. Severed Socket (Disconnect) │ Server drops TCP connection after     │
│                                │ receiving request body (no response). │
├────────────────────────────────┼───────────────────────────────────────┤
│ 3. Flaky Eventual Consistency  │ State query returns 404 for 8 seconds,│
│                                │ then returns updated state on 4th try.│
├────────────────────────────────┼───────────────────────────────────────┤
│ 4. Rate-Limiting Storm         │ Server returns HTTP 429 Too Many Req  │
│                                │ with `Retry-After: 3` for 3 attempts. │
├────────────────────────────────┼───────────────────────────────────────┤
│ 5. Downstream Worker Crash     │ Worker process killed via SIGKILL     │
│                                │ immediately after mutation sent.      │
├────────────────────────────────┼───────────────────────────────────────┤
│ 6. Redis Master Failover       │ Trigger Redis master crash during     │
│                                │ in-flight lock; verify fencing safety.│
├────────────────────────────────┼───────────────────────────────────────┤
│ 7. Stale Worker Lease Expiry   │ Pause worker process past 15s TTL;    │
│                                │ assert conditional SQL rejects write. │
├────────────────────────────────┼───────────────────────────────────────┤
│ 8. DB Failover & Recovery Gates│ Trigger forced failover; assert Gate 1│
│                                │ (primary isolation), Gate 2 (worker   │
│                                │ drain/egress cut), Gate 3 (+1M seed), │
│                                │ Gate 4 (in-flight reconcile), Gate 5  │
│                                │ (ingress un-freeze & traffic restore).│
└────────────────────────────────┴───────────────────────────────────────┘
```

### Chaos Test: Quarantine Exit Protocols
- **Action:** Action enters `MANUAL_INTERVENTION_REQUIRED` due to simulated verification timeout.
- **Test Case A (`OPERATOR_REVERIFY`):** Operator issues reverify call; mock returns matched state; action transitions to `VERIFIED_SUCCESS`.
- **Test Case B (`OPERATOR_COMPENSATE`):** Operator confirms failure; authorizes compensation; action transitions to `RECOVERING` $\to$ `RECONCILED`.
- **Test Case C (`OPERATOR_RECONCILE_MANUAL`):** Operator submits signed audit note; action transitions to `RECONCILED` with audit trail.

---

## 4. Reproducible Empirical Performance Benchmark Specification

> [!IMPORTANT]
> All throughput targets below represent **unverified design hypotheses**. They must be empirically tested and measured using this standardized procedure during Milestone 3.

```
┌────────────────────────────────────────────────────────────────────────┐
│                 EMPIRICAL PERFORMANCE HYPOTHESES MATRIX                │
├────────────────────────────────┬───────────────────────────────────────┤
│ Benchmark Profile              │ Hypothesis (Target Under Evaluation)  │
├────────────────────────────────┼───────────────────────────────────────┤
│ Profile 1: Ingress Fast-Reject │ Hypothesis: ≥ 2,000 req/sec           │
│ (Schema / CEL Policy Rejection)│ Target Latency: P95 ≤ 10ms            │
├────────────────────────────────┼───────────────────────────────────────┤
│ Profile 2: Single-Node Ingress │ Hypothesis: 300 – 450 req/sec         │
│ (FastAPI + Redis + DB + Temporal) Target Latency: P95 ≤ 35ms, P99 ≤ 65ms│
├────────────────────────────────┼───────────────────────────────────────┤
│ Profile 3: Horizontal Cluster  │ Hypothesis: 1,200 – 1,800 req/sec     │
│ (5 Web Pods + PgBouncer + RDS) │ Target Latency: P95 ≤ 40ms, P99 ≤ 80ms│
├────────────────────────────────┼───────────────────────────────────────┤
│ Profile 4: Cryptographic Hash  │ Hypothesis: ≥ 50,000 1KB digests/sec  │
│ (In-memory BLAKE3 Tree Hashing)│ per dedicated CPU core                │
└────────────────────────────────┴───────────────────────────────────────┘
```

### Reproducible Benchmark Protocol
1. **Infrastructure Provisioning:**
   - Client Load Generator: AWS `c6i.2xlarge` running `locust`.
   - Web Cluster: 3x AWS `c6i.xlarge` (4 vCPU, 8 GB RAM).
   - Database: AWS Aurora PostgreSQL Serverless v2 (min 4 ACUs, max 16 ACUs) on NVMe storage with PgBouncer.
   - Redis: AWS ElastiCache `cache.m6g.large`.
2. **Workload Execution:**
   - 5-minute ramp-up phase from 50 to 250 req/sec.
   - 20-minute sustained load phase at 500 concurrent virtual users.
   - Workload composition: 70% Action Proposals, 20% Status Queries, 10% Duplicate Invocations.
3. **Evaluation & Documentation:**
   - Capture actual $P_{50}, P_{90}, P_{95}, P_{99}$ latency histograms and throughput curves.
   - Document actual measured values in `BENCHMARK_RESULTS.md`, replacing design hypotheses.
