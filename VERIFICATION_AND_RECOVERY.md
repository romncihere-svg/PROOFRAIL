# PROOFRAIL — Independent Verification & Recovery Architecture

## 1. The Verification Imperative

The bedrock architectural axiom of PROOFRAIL states:
> **"An AI agent's statement that an action succeeded is not proof that the external action succeeded."**

In real-world enterprise infrastructure:
- **Asynchronous Dropped Jobs:** Downstream APIs routinely return HTTP 202 or 200 indicating request acceptance, but subsequent backend worker failures drop or rollback the mutation silently.
- **Client Socket Drops (Indeterminate State):** The client transmits an HTTP request, but the network connection severs before the response bytes arrive. Did the database commit the write or abort it?
- **Agent Hallucinations:** Autonomous models frequently confuse intent with execution, reporting to users that database rows were updated or emails were sent when no tool call was actually executed.

PROOFRAIL's **Independent Verification Engine** acts as an out-of-band truth arbiter, querying authoritative systems of record to verify state mutations before declaring an action successful.

---

## 2. Independent Verification Flow Diagram

```mermaid
flowchart TD
    Start["Phase 2: Mutation Completed\n(or Indeterminate Disconnect)"] --> ModeSelect{"Select Verification Mode\n(Adapter Config)"}
    
    ModeSelect -->|Strong Consistency| DirectQuery["Mode A: Synchronous Direct Query\n(Immediate read probe via read-only adapter)"]
    ModeSelect -->|Eventual Consistency| PollingLoop["Mode B: Asynchronous Polling Backoff\n(Probe at 2s, 5s, 15s, 30s, up to deadline)"]
    ModeSelect -->|Webhook Driven| CallbackWait["Mode C: Inbound Webhook Attestation\n(Await signed HMAC callback from target system)"]
    ModeSelect -->|No Read API Available| AttestOnly["Mode D: Transport Attestation Only\n(Flagged as UNVERIFIABLE_ATTESTATION in receipt)"]

    DirectQuery --> EvalPredicate{"Evaluate State Assertion Predicate"}
    PollingLoop --> EvalPredicate
    CallbackWait --> EvalPredicate
    AttestOnly --> TermAttest["Mark ATTESTED_UNVERIFIED\n(Expose caveat in audit receipt)"]

    EvalPredicate -->|State Matches Expected| Match["Mark VERIFIED_SUCCESS\nStage in evidence.pending_events"]
    EvalPredicate -->|State Mismatch & Time Left| PollingLoop
    EvalPredicate -->|State Mismatch Deterministically Proven| Fail["Mark VERIFICATION_FAILED\nTrigger 3-Tier Compensation Taxonomy"]
    EvalPredicate -->|Polling Deadline Expired (Inconclusive)| Timeout["Mark VERIFICATION_TIMED_OUT\nTransition to MANUAL_INTERVENTION_REQUIRED\n(Suspended / Quarantined, Non-Terminal; Do NOT auto-compensate!)"]
```

---

## 3. Strict Separation: Verification Mismatch vs. Verification Timeout

A critical architectural rule governs failure handling:
> **A verification timeout must NEVER automatically trigger compensating transactions.**

1. **Deterministic State Mismatch (`VERIFICATION_FAILED`):**
   - The probe successfully queries the target system and deterministically proves that the expected mutation did NOT occur (e.g., account balance was not modified, resource status remains unchanged, or an explicit rejection record exists).
   - Because failure is confirmed, this state safely initiates the **3-Tier Compensation Safety Taxonomy**.
2. **Inconclusive Verification Timeout (`VERIFICATION_TIMED_OUT`):**
   - The polling window expires without receiving a positive match or a definitive failure (e.g., downstream read replica lag, read API throttling).
   - The external mutation may have successfully committed on the primary system, but read propagation was delayed.
   - Automatically issuing a rollback (such as a refund or resource deletion) against an action that actually succeeded would corrupt production data and double-reconcile transactions.
   - Therefore, timeouts transition strictly to **`MANUAL_INTERVENTION_REQUIRED` (Suspended / Quarantined, Non-Terminal)**.

### 3.1 Handling Category C Forwarded Requests & Ambiguous Outcomes on Class 3 Targets

In the event of a network drop, timeout, or post-commit dispatch race against a **Class 3 Non-Cooperating Target** where the request crossed the **Category C In-Flight Boundary** (the proxy committed the socket write and transmitted request bytes across the external network):

1. **The Unrecallable Network Boundary:** Once TCP bytes are released to a non-cooperating external API, the mutation cannot reliably be cancelled or recalled. Internal database transactions and proxy filters have completed their roles; the outcome on the external system is fundamentally ambiguous.
2. **Database Fencing Rejection:** If a stale worker attempts TX 3 to record `MUTATION_APPLIED`, TX 3's explicit 4-step row-locking protocol on `action:{action_id}` detects `current_token > :fencing_token`, raises `StaleFencingTokenError`, and aborts (`ROLLBACK`). The stale worker cannot mark the mutation applied or advance the action.
3. **Mandatory Independent Verification (Phase 2):** The action is transitioned to `INDETERMINATE` and an out-of-band Phase 2 probe is dispatched to discover ground-truth external state (e.g. querying transaction ledgers, account balances, or resource entity lists).
4. **Anomaly Detection & Quarantine (`MANUAL_INTERVENTION_REQUIRED`):**
   - If the probe reveals that the mutation was executed twice (e.g., balance debited twice, counter incremented by 2, or duplicate records created), or if the outcome remains inconclusive:
   - The action is immediately marked `VERIFICATION_FAILED` or `VERIFICATION_TIMED_OUT` and transitions to **`MANUAL_INTERVENTION_REQUIRED`** (quarantined).
5. **Strict Prohibition of Automatic Compensation:** 
   > [!CAUTION]
   > **Automatic compensation is strictly prohibited when Category C duplicate or ambiguous anomalies are detected.**
   > If an external legacy system executed a duplicate mutation, executing an automated inverse operation (such as an automated refund or deletion saga) risks issuing duplicate refunds, destroying legitimate customer state, or compounding corruption. An authenticated human operator (`admin` / `security_lead`) must inspect target vendor logs and execute authorized quarantine resolution (`OPERATOR_RECONCILE_MANUAL` or `OPERATOR_COMPENSATE`).

---

## 4. The 3-Tier Compensation Safety Taxonomy

In enterprise production, **automatic inverse operations are frequently dangerous and destructive**:
- Automatically refunding a payment can trigger merchant processing fees, alert fraud systems, and send confusing cancellation notifications to paying users.
- Automatically deleting a cloud server destroys diagnostic state, ephemeral logs, and data volumes required to investigate why the initial mutation failed.
- Non-commutative state changes can orphan or corrupt dependent assets.

PROOFRAIL enforces a **3-Tier Compensation Safety Taxonomy**:

```mermaid
flowchart TD
    Failure["VERIFICATION_FAILED Detected\n(Deterministic Mismatch)"] --> CheckPolicy{"Check Target Adapter\nCompensation Classification"}
    
    CheckPolicy -->|Type 1: SAFE_CLEANUP| AutoClean["Type 1: Autonomous Safe Cleanup\n• Release uncommitted DB reservations\n• Delete unreferenced temporary S3 files\n• Release unassigned IP locks\nAction: Execute Inverse Immediately"]
    
    CheckPolicy -->|Type 2: GATED_COMPENSATION| HITLGate["Type 2: Gated Reversible Action\n• Payment refunds\n• Email retraction notices\n• User account deactivations\nAction: Suspend & Require Human Sign-Off"]
    
    CheckPolicy -->|Type 3: QUARANTINE_AND_ISOLATE| Quarantine["Type 3: Dangerous / Non-Reversible (Default)\n• VM terminations with attached storage\n• Database table drops\n• Production permission modifications\nAction: Quarantine Resource, Freeze Mutations, Page On-Call"]

    AutoClean --> Reconciled["Mark RECONCILED"]
    HITLGate --> HumanChoice{"Operator Approves Rollback?"}
    HumanChoice -->|Yes| ExecComp["Execute Compensating Action"] --> Reconciled
    HumanChoice -->|No / Manual Fix| ManualDone["Operator Resolves Manually"] --> Reconciled
    Quarantine --> Escalate["Mark MANUAL_INTERVENTION_REQUIRED (Suspended / Quarantined)\nCreate Incident Ticket (PagerDuty / Jira)"]
```

### Classification Specifications:
1. **Tier 1: `SAFE_CLEANUP` (Autonomous Inverse Allowed):**
   - Applies only to operations with zero user-visible side effects and no data destruction (e.g., releasing temporary distributed reservations, deleting unreferenced scratch blobs).
2. **Tier 2: `GATED_COMPENSATION` (Human Authorization Required):**
   - Applies to operations carrying monetary or customer communication consequences (e.g., refunds, email cancellations). The recovery workflow halts in `PENDING_APPROVAL`, alerting human reviewers with a proposed rollback plan.
3. **Tier 3: `QUARANTINE_AND_ISOLATE` (Default for State-Mutating Resources):**
   - Applies to destructive or state-altering mutations (e.g., VM terminations, record deletions). PROOFRAIL **never** automatically deletes these resources. Instead, it marks the entity `QUARANTINED`, revokes the agent's permission to touch that resource ID, records the failure receipt, and creates a high-priority incident for human on-call engineers.

---

## 5. Authorized Quarantine Exit Protocol (`MANUAL_INTERVENTION_REQUIRED`)

An action quarantined in `MANUAL_INTERVENTION_REQUIRED` is in a **suspended non-terminal state**. Ordinary automated workers are strictly prevented from resuming it. Only an authenticated human operator with role `admin` or `security_lead` can execute one of three authorized exit transitions:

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

1. **`OPERATOR_REVERIFY`:**
   - The operator triggers a manual re-probe against the target system.
   - If the external system finally achieved eventual consistency and now matches the expected outcome, the action transitions to `VERIFIED_SUCCESS` and commits to the evidence ledger.
2. **`OPERATOR_COMPENSATE`:**
   - The operator confirms that the mutation was indeed partially executed or corrupted, and authorizes the registered compensating saga.
   - The workflow advances to `RECOVERING` $\to$ `RECONCILED`.
3. **`OPERATOR_RECONCILE_MANUAL`:**
   - The operator resolves the state discrepancy directly in the external system out-of-band (e.g., via database admin console or vendor support).
   - The operator records an administrative audit note with a digital signature, transitioning the action directly to `RECONCILED`.
