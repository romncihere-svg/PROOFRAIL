# ADR 0004: Action Verification Model — Two-Phase Independent Verification

## Status
Accepted (Amended & Finalized)

## Context
A fundamental vulnerability of autonomous AI agent architectures is the unvalidated assumption of success. When an LLM executes a tool call:
1. The tool client might receive an HTTP 200 OK from an API endpoint, but the target system's asynchronous backend might subsequently fail or queue the job indefinitely.
2. The agent might misunderstand or hallucinate the tool output, claiming in subsequent conversation turns that an action succeeded when the API call failed or was rejected.
3. Network timeouts or partial socket drops can leave the client in an indeterminate state: did the mutation apply on the server before the connection dropped?

However, naive verification state handling introduces operational disasters:
- Conflating an **actual state mismatch** with a **verification timeout** causes the platform to automatically trigger compensating rollbacks against mutations that simply experienced eventual consistency lag, corrupting live business state.

## Decision
PROOFRAIL establishes a **Two-Phase Independent Verification Model** with strict separation between verified failure and verification timeout:

### Phase 1: Execution Phase (Intent & Mutation)
1. The agent submits an `ActionProposal` specifying the target action, target system adapter, parameters, and expected outcome assertion.
2. PROOFRAIL validates the proposal against policy, acquires necessary approvals, binds a stable **UUIDv7** `operation_id`, acquires a PostgreSQL fencing token, and executes the mutation against the external target via a sandboxed adapter.
3. PROOFRAIL records the immediate external response, raw status codes, latency, and transport headers into sanitized storage.
4. **Indeterminate Network Drops:** If a socket drops or times out during Phase 1, PROOFRAIL refuses to blind-retry the mutation. The action transitions to `INDETERMINATE` and proceeds immediately to Phase 2 out-of-band state discovery.

### Phase 2: Independent Verification Phase (Ground Truth Attestation)
1. Rather than relying on the agent or the immediate response of Phase 1, PROOFRAIL dispatches an independent verification activity to query the external system of record through a read-only verification channel (or read replica / direct query API).
2. The verification engine checks whether the intended state mutation actually persists in the external system according to deterministic assertion predicates (e.g., `external_account.balance == expected_balance`, `cloud_instance.status == 'TERMINATED'`).
3. Verification supports three execution modes:
   - **Synchronous Direct Query:** Immediate read query executed right after mutation if the target API provides strong read-after-write consistency.
   - **Asynchronous Eventual Consistency Polling:** Exponential backoff polling (e.g., probe at 1s, 5s, 15s, 60s, up to a configurable deadline) for systems with delayed indexing or asynchronous queues.
   - **Inbound Webhook / Outbox Callback Attestation:** Listening for an external callback event carrying a cryptographic signature from the target system confirming state commitment.
4. **Systems Lacking Read Query APIs:** For target systems without any read API, PROOFRAIL marks the verification outcome as `UNVERIFIABLE_ATTESTATION_ONLY`. This status is explicitly surfaced on the action receipt and audit log with an unverified caveat.

### Phase 3: Resolution & Distinct Terminal vs. Suspended Paths
PROOFRAIL strictly differentiates between deterministic state mismatch and verification timeout:

1. **`VERIFIED_SUCCESS` (Terminal):**
   - Assertion predicate evaluates to `TRUE`. External ground truth is confirmed. Action seals in evidence ledger.
2. **`VERIFICATION_FAILED` (Deterministic Mismatch):**
   - Probe deterministically proved that external state does NOT match the intended outcome (e.g., account balance unchanged, instance still active, or explicit target error returned).
   - This represents a verified failure. It initiates the **3-Tier Compensation Safety Taxonomy** (`SAFE_CLEANUP`, `GATED_COMPENSATION`, or `QUARANTINE_AND_ISOLATE`).
3. **`VERIFICATION_TIMED_OUT` (Inconclusive Timeout):**
   - The polling window expired without positive confirmation or definitive rejection (e.g., downstream read replica lag, network partitions to read endpoints).
   - **A timeout must NEVER automatically trigger compensating transactions.** Automatically rolling back an action whose outcome is unknown risks executing a refund on a charge that never cleared or terminating an active production workload.
   - Action transitions to **`MANUAL_INTERVENTION_REQUIRED` (Suspended / Quarantined, Non-Terminal)**.

### Phase 4: Authorized Quarantine Exit Protocol (`MANUAL_INTERVENTION_REQUIRED`)
An action in `MANUAL_INTERVENTION_REQUIRED` is in a **suspended/quarantined non-terminal state**. Ordinary automated workers are strictly prevented from resuming it. Only an authenticated human operator with role `admin` or `security_lead` can execute one of three authorized exit transitions:
1. **`OPERATOR_REVERIFY`:** Re-dispatches Phase 2 verification probes. If ground truth is now observable (eventual consistency resolved), action transitions to `VERIFIED_SUCCESS`.
2. **`OPERATOR_COMPENSATE`:** Human inspects target, determines mutation was partially applied or failed, and explicitly authorizes the compensating saga $\to$ transitions to `RECOVERING` $\to$ `RECONCILED`.
3. **`OPERATOR_RECONCILE_MANUAL`:** Human manually fixes target state out-of-band and signs an administrative audit note $\to$ transitions directly to `RECONCILED`.

## Consequences

### Positive
- Prevents catastrophic automated rollbacks of mutations that succeeded but suffered delayed read propagation.
- Clearly separates deterministic failures from inconclusive timeouts.
- Establishes strict human governance for quarantined resources.

### Negative / Trade-offs
- Verification timeouts require human operator attention and cannot be resolved autonomously.
