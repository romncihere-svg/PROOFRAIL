# PROOFRAIL — Principal Architecture Review & Critical Engineering Analysis

## Executive Summary

This document provides a comprehensive, critical engineering review of the initial PROOFRAIL architecture design across its 14 specifications and 8 Architectural Decision Records (ADRs). 

While the baseline architecture establishes a strong foundational thesis—that **an AI agent's statement that an action succeeded is not proof that the external action succeeded**—this review identifies ten critical areas where real-world distributed systems failure modes, security constraints, regulatory privacy rules, and subtle contradictions between specifications must be resolved before production implementation.

---

## Findings & Remediation Matrix

| # | Issue Area | Severity | Core Vulnerability / Contradiction | Proposed Architectural Correction | Affected Documents |
| :-: | :--- | :---: | :--- | :--- | :--- |
| **1** | **Idempotency & Legitimate Repeats** | **Critical** | Deriving idempotency keys purely from business payload attributes suppresses legitimate repeated business operations (e.g., charging monthly subscriptions, provisioning identical VMs). | Decouple Invocation Nonces from Semantic Payload Hashes; introduce `IdempotencyScope` and client-supplied `invocation_id` with bounded time windows. | `ADR 0005`, `SYSTEM_DESIGN.md`, `API_SPECIFICATION.md`, `DATABASE_SCHEMA.md` |
| **2** | **Distributed Locking & Fencing** | **Critical** | Standard Redis TTL locks (`SET NX PX`) suffer from split-brain execution during process GC pauses or network delays (Kleppmann's Redlock critique). | Implement monotonic Fencing Tokens (`lock_token`), heartbeated lease renewals, and atomic Lua verification on release. | `ADR 0005`, `SYSTEM_DESIGN.md`, `EXECUTION_LIFECYCLE.md` |
| **3** | **External Exactly-Once Limits** | **High** | Residual ambiguity regarding what PROOFRAIL guarantees when interacting with non-idempotent third-party APIs. | Formally define the distributed execution boundary: guarantee At-Least-Once Delivery + At-Most-Once / Idempotent Target Mutation (where supported) + Out-of-Band State Reconciliation. | `ARCHITECTURE.md`, `ENGINEERING_REQUIREMENTS.md`, `ADR 0004` |
| **4** | **Unsafe Inverse Compensations** | **Critical** | Naive automatic inverse actions (e.g., auto-refunding payments, deleting cloud resources) cause business disruption, financial fees, and cascading inconsistencies. | Implement a 3-tier Compensation Safety Taxonomy: `SAFE_CLEANUP`, `GATED_COMPENSATION`, and `QUARANTINE_AND_ISOLATE` (quarantine by default for high-impact mutations). | `VERIFICATION_AND_RECOVERY.md`, `SYSTEM_DESIGN.md`, `DATABASE_SCHEMA.md` |
| **5** | **Evidence Collection vs. PII / GDPR** | **Critical** | Storing raw network captures in relational tables and hashing them into immutable ledgers violates GDPR Right-to-Erasure and PCI-DSS. | Implement a Two-Stream Architecture: Keyed Wire Digest for non-repudiation + Deterministically Redacted Operational View in DB + Crypto-shredded ephemeral capture vault. | `SECURITY_MODEL.md`, `DATABASE_SCHEMA.md`, `OBSERVABILITY.md`, `ADR 0006` |
| **6** | **Privileged DB Threat Model** | **High** | PostgreSQL triggers (`prevent_evidence_tampering`) can be bypassed or disabled by a database superuser or cloud administrator. | Explicitly document DB trigger boundaries; anchor periodic Merkle roots to external WORM storage (S3 Object Lock Compliance Mode) and HSM-backed cloud KMS keys. | `THREAT_MODEL.md`, `SECURITY_MODEL.md`, `DATABASE_SCHEMA.md`, `ADR 0006` |
| **7** | **Conflicting Duplicate API Behaviors** | **High** | `API_SPECIFICATION.md` returns HTTP 409 for duplicates, while `ADR 0005` specifies returning cached HTTP 200 execution results, and `DEVELOPMENT_ROADMAP.md` has an ambiguous 60s rule. | Reconcile with IETF Idempotency-Key HTTP standard: HTTP 409 Conflict for active in-flight executions; HTTP 200 with `Idempotency-Replayed: true` for completed actions. | `API_SPECIFICATION.md`, `DEVELOPMENT_ROADMAP.md`, `ADR 0005` |
| **8** | **Unrealistic Performance Claims** | **Medium** | Single-node claim of 1,000 actions/sec with P99 < 50ms does not account for synchronous DB writes, Redis locks, and Temporal gRPC round-trips in Python. | Provide realistic benchmark profiles: In-memory fast path (2,000+ ops/sec) vs. Durable end-to-end path (250–400 req/sec per 4 vCPU node); specify concrete cloud hardware. | `ENGINEERING_REQUIREMENTS.md`, `TESTING_STRATEGY.md`, `DEPLOYMENT_ARCHITECTURE.md` |
| **9** | **Ambiguous State Machine Boundaries** | **High** | State transitions between `INDETERMINATE`, `VERIFICATION_FAILED`, and `MANUAL_INTERVENTION_REQUIRED` lack formal determinism and exit conditions. | Establish a formal State Transition & Invariant Table defining strict preconditions, entry criteria, timeout bounds, and terminal resolution rules for every state. | `SYSTEM_DESIGN.md`, `EXECUTION_LIFECYCLE.md`, `VERIFICATION_AND_RECOVERY.md` |
| **10** | **Cross-Document Contradictions** | **High** | Contradictions identified: sync vs. async API execution, large payload S3 offloading missing in schema, sequential tenant hash-chain locking bottlenecks, and MCP client timeout limits. | Systematically align schema columns (`payload_storage_uri`), clarify synchronous client polling vs. long-running MCP tokens, and specify asynchronous batched ledger committers. | `DATABASE_SCHEMA.md`, `API_SPECIFICATION.md`, `ADR 0006`, `ADR 0007` |

---

## Detailed Engineering Analysis & Proposed Corrections

### 1. Idempotency Redesign: Legitimate Repeated Business Actions

#### The Problem
In `ADR 0005` and `SYSTEM_DESIGN.md`, the idempotency key was formulated as:
$$\text{Key} = \text{BLAKE3}\Big(\text{TenantID} \,\|\, \text{AgentID} \,\|\, \text{TargetSystem} \,\|\, \text{ActionType} \,\|\, \text{CanonicalPayloadJSON} \,\|\, \text{CorrelationScopeID}\Big)$$

If an AI agent intentionally executes two distinct, legitimate actions that happen to share identical payloads—for example:
- Charging a customer a \$50 monthly subscription fee for January, and then charging \$50 for February.
- Provisioning three identical `t3.medium` instances in AWS in a loop.
- Appending two identical \$10 store credit adjustments for customer compensation.

...and the client either omits `CorrelationScopeID` or passes a static conversation ID, PROOFRAIL's Tier-1/Tier-2 idempotency gates will incorrectly treat the second legitimate operation as an accidental duplicate, suppressing it and returning the cached receipt of the first action. This causes silent financial and operational omissions.

#### Proposed Architectural Correction
Disentangle **Client Invocation Identity** from **Semantic Payload Fingerprints**:

```mermaid
flowchart TD
    Req["Incoming Action Proposal"] --> CheckClientKey{"Client Provided\n'Idempotency-Key' / 'Invocation-ID'?"}
    
    CheckClientKey -->|Yes| ClientKey["Bind Key:\nKey = BLAKE3(TenantID || AgentID || ClientProvidedKey)"]
    CheckClientKey -->|No| DeriveKey["Auto-Derive Scoped Invocation Key:\nKey = BLAKE3(TenantID || AgentID || Target || Action || Payload || Nonce / StepIndex / TimestampWindow)"]
    
    ClientKey --> CheckScope{"Check Action Policy\n'deduplication_scope'"}
    DeriveKey --> CheckScope
    
    CheckScope -->|EXACT_INVOCATION (Default)| ModeA["Exact Invocation Dedup:\nSuppresses retries of the SAME attempt.\nAllows repeated actions if Invocation-ID differs."]
    CheckScope -->|SEMANTIC_WINDOW| ModeB["Sliding Semantic Window:\nSuppresses identical payloads within N seconds\n(e.g., prevent accidental double-clicks within 60s)."]
```

1. **Explicit Client Invocation Nonce:**
   - Every proposal must accept an optional `Idempotency-Key` (UUIDv7 or opaque string).
   - If provided, PROOFRAIL guarantees that repeated requests with the **same** key represent retries of the **same single business event**.
   - Distinct business events (even with identical payloads) **must** supply distinct keys.
2. **Deterministic Auto-Derivation (When Key Omitted):**
   - If omitted by the agent, PROOFRAIL derives the key by including a required `turn_id` or `step_index` from the agent framework context. If neither is provided, PROOFRAIL treats the request as a non-deduplicated unique invocation (generating a server-side UUIDv7).
3. **Policy-Level Semantic Deduplication (`deduplication_scope`):**
   - For specific sensitive actions (e.g., `stripe.charges.create`), policies can define a sliding semantic deduplication rule:
     ```yaml
     deduplication:
       mode: "SEMANTIC_SLIDING_WINDOW"
       window_seconds: 60
       fields: ["customer_id", "amount_cents", "currency"]
     ```
     This prevents accidental rapid-fire double charges while permitting identical charges across separate days or billing cycles.

---

### 2. Safe Distributed Locking, Lease Renewal & Fencing Tokens

#### The Problem
In `ADR 0005`, PROOFRAIL specified using Redis `SET key lock_value NX PX 60000` to prevent concurrent duplicate executions.

As proven in distributed systems literature (Martin Kleppmann's formal analysis of distributed locks), **TTL-based locks without fencing tokens are unsafe**:
1. Worker A acquires the lock with a 60-second TTL.
2. Worker A experiences an unexpected 65-second stop-the-world garbage collection pause, CPU throttling, or asynchronous event loop starvation.
3. The Redis TTL expires; the lock is deleted.
4. Worker B receives an identical request, acquires the lock, and begins executing the mutation.
5. Worker A wakes up from its pause. Believing it still holds the lock, Worker A issues the mutation to the external target.
6. **Result:** Both Worker A and Worker B execute the mutation concurrently, causing split-brain double execution and bypassing idempotency entirely.

#### Proposed Architectural Correction

```mermaid
sequenceDiagram
    autonumber
    participant WorkerA as Worker A
    participant Redis as Redis (Distributed Lock & Fencing Counter)
    participant Target as External Target / PostgreSQL Ledger

    WorkerA->>Redis: Atomic Script: Acquire Lock & Increment Fencing Counter
    Redis-->>WorkerA: Lock Acquired (Token: 42, Lease: 30s)
    
    rect rgb(240, 248, 255)
        Note over WorkerA: Background Task: Lease Renewal Heartbeat (every 10s)
        WorkerA->>Redis: Extend Lease if Token == 42
    end

    Note over WorkerA: Long GC Pause / Network Freeze (Lease Expires)
    
    actor WorkerB as Worker B
    WorkerB->>Redis: Acquire Lock & Increment Counter
    Redis-->>WorkerB: Lock Acquired (Token: 43, Lease: 30s)
    WorkerB->>Target: Execute Mutation (Fencing Token: 43)
    Target-->>WorkerB: Accepted (State committed at Token 43)

    Note over WorkerA: Worker A Wakes Up
    WorkerA->>Target: Attempt Mutation (Fencing Token: 42)
    Target-->>WorkerA: REJECTED (Stale Token: 42 < Current 43)
    
    WorkerA->>Redis: Attempt Lock Release
    Redis-->>WorkerA: Lock Not Released (Token Mismatch)
```

1. **Monotonic Fencing Tokens:**
   - Every lock acquisition in Redis executes an atomic Lua script that increments a 64-bit integer counter:
     ```lua
     -- Atomic Lock Acquisition with Fencing Token
     local lock_key = KEYS[1]
     local counter_key = KEYS[2]
     local client_id = ARGV[1]
     local ttl_ms = ARGV[2]

     if redis.call("set", lock_key, client_id, "NX", "PX", ttl_ms) then
         local token = redis.call("incr", counter_key)
         return {1, token}
     else
         return {0, 0}
     end
     ```
2. **Lease Renewal Heartbeat:**
   - Instead of a long static 60-second TTL, locks are granted with a 15-second lease.
   - An active worker maintains a background heartbeat task that extends the TTL by 15 seconds every 5 seconds as long as the execution task is healthy.
   - If the worker process freezes or crashes, the lock expires within 15 seconds rather than 60 seconds.
3. **Fencing Propagation to Database & External Systems:**
   - The fencing token is recorded in `execution.action_attempts.fencing_token`.
   - When writing state changes or dispatching to external targets supporting version headers (e.g., optimistic concurrency control), the fencing token is passed downstream. If an external API does not support version headers, the database state machine verifies that no higher fencing token has committed an attempt before advancing the workflow.
4. **Safe Atomic Release via Lua:**
   - Locks are released only if the client ID still matches:
     ```lua
     if redis.call("get", KEYS[1]) == ARGV[1] then
         return redis.call("del", KEYS[1])
     else
         return 0
     end
     ```

---

### 3. Clear Limits of Exactly-Once Execution Across External Systems

#### The Problem
While `ARCHITECTURE.md` briefly mentions that distributed transactions cannot guarantee end-to-end exactly-once mutations without 2PC, marketing terms and vague platform claims can lead engineers to assume PROOFRAIL magically guarantees exactly-once execution across any arbitrary third-party REST API.

#### Proposed Architectural Clarification
Explicitly establish the theoretical and practical boundaries using the **Four-Layer Distributed Execution Taxonomy**:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                   PROOFRAIL DISTRIBUTED GUARANTEE TAXONOMY                  │
├──────────────────────────┬──────────────────────────────────────────────────┤
│ Layer 1: Ingress Gateway │ At-Least-Once Delivery                           │
│                          │ (Client retries accepted; duplicates deduplicated)│
├──────────────────────────┼──────────────────────────────────────────────────┤
│ Layer 2: Orchestration   │ Exactly-Once State Transition                    │
│                          │ (Temporal event-sourced durable consensus)       │
├──────────────────────────┼──────────────────────────────────────────────────┤
│ Layer 3: Network Egress  │ At-Least-Once Network Transmission               │
│                          │ (TCP socket retries across network boundaries)   │
├──────────────────────────┼──────────────────────────────────────────────────┤
│ Layer 4: External Effect │ System-Dependent Effect Boundary:                │
│                          │ • Category A (Idempotent API): Exactly-Once Effect│
│                          │ • Category B (Non-Idempotent): At-Least-Once Effect│
│                          │ • Category C (Blind Mutation): Indeterminate Probe│
└──────────────────────────┴──────────────────────────────────────────────────┘
```

1. **Target Category A — Native Idempotency Supported (e.g., Stripe, AWS, GitHub):**
   - *Downstream Support:* Target supports client-provided idempotency keys (e.g., `Idempotency-Key: <key>`).
   - *PROOFRAIL Guarantee:* **Exactly-Once Semantic Effect.** Even if PROOFRAIL's network socket drops and retries the HTTP POST, the external system deduplicates the mutation.
2. **Target Category B — Idempotent by Nature (e.g., HTTP PUT, DELETE, SQL `UPDATE SET balance = 100`):**
   - *Downstream Support:* State replacement rather than delta mutation.
   - *PROOFRAIL Guarantee:* **Exactly-Once Final State.** Multiple retries produce the identical final state.
3. **Target Category C — Non-Idempotent Delta Mutations without Keys (e.g., Legacy SOAP, standard HTTP POST `/charges` without keys):**
   - *Downstream Support:* Target processes every incoming HTTP POST as a new transaction.
   - *PROOFRAIL Guarantee:* **At-Least-Once Network Dispatch with Strict Pre- and Post-Verification.** PROOFRAIL *cannot* guarantee exactly-once external execution. If a timeout occurs, PROOFRAIL **refuses to blind-retry**. Instead, it transitions to `INDETERMINATE` and dispatches an out-of-band Phase 2 read query to check if the record exists before deciding whether to retry, abort, or compensate.

---

### 4. Redesigning Compensation & Reconciliation: Avoiding Unsafe Inverses

#### The Problem
In `VERIFICATION_AND_RECOVERY.md`, the recovery engine was described as executing naive inverse operations: *"refund_charge for create_charge, delete_vm for create_vm"*.

In enterprise production, **automatic inverse operations are frequently dangerous and destructive**:
1. **Financial Penalties & User Panic:** Automatically refunding a payment because an internal verification probe timed out can trigger merchant processing fees, alert fraud systems, and send confusing cancellation notifications to paying users.
2. **Data Destruction:** Automatically issuing `DELETE` on a cloud server or database record destroys transient diagnostic state, ephemeral logs, and data volumes that are required to investigate why the initial mutation failed.
3. **Non-Commutative State Changes:** If an agent creates a resource, and an external system or human attaches secondary assets to it (e.g., attaches an Elastic IP or customer data) within seconds, issuing an automatic delete can orphan or corrupt dependent assets.

#### Proposed Architectural Redesign

```mermaid
flowchart TD
    Failure["Verification Mismatch or Discrepancy Detected"] --> CheckPolicy{"Check Target Adapter\nCompensation Classification"}
    
    CheckPolicy -->|Type 1: SAFE_CLEANUP| AutoClean["Type 1: Autonomous Safe Cleanup\n• Release uncommitted DB reservations\n• Delete unreferenced temporary S3 files\n• Release unassigned IP locks\nAction: Execute Inverse Immediately"]
    
    CheckPolicy -->|Type 2: GATED_COMPENSATION| HITLGate["Type 2: Gated Reversible Action\n• Payment refunds\n• Email retraction notices\n• User account deactivations\nAction: Suspend & Require Human Sign-Off"]
    
    CheckPolicy -->|Type 3: QUARANTINE_AND_ISOLATE| Quarantine["Type 3: Dangerous / Non-Reversible\n• VM terminations with attached storage\n• Database table drops\n• Production permission modifications\nAction: Quarantine Resource, Freeze Mutations, Page On-Call"]

    AutoClean --> Reconciled["Mark RECONCILED_ROLLED_BACK"]
    HITLGate --> HumanChoice{"Operator Approves Rollback?"}
    HumanChoice -->|Yes| ExecComp["Execute Compensating Action"] --> Reconciled
    HumanChoice -->|No / Manual Fix| ManualDone["Operator Resolves Manually"] --> Reconciled
    Quarantine --> Escalate["Mark MANUAL_INTERVENTION_REQUIRED\nCreate Incident Ticket (PagerDuty / Jira)"]
```

1. **Formal Compensation Classification Hierarchy:**
   - **Class 1: `SAFE_CLEANUP` (Autonomous Inverse Allowed):**
     Operations that have zero user-visible side effects and destroy no user data (e.g., deleting an empty staging directory, canceling an uncommitted distributed lock, releasing an unbilled reservation).
   - **Class 2: `GATED_COMPENSATION` (Human-in-the-Loop Approval Required):**
     Operations that carry monetary or customer communication consequences (e.g., refunding charges, rolling back an order status). The recovery workflow halts and requests human sign-off with a proposed rollback plan.
   - **Class 3: `QUARANTINE_AND_ISOLATE` (Default for State-Mutating Operations):**
     Destructive or state-altering mutations (e.g., terminating instances, deleting records). PROOFRAIL **never** automatically deletes or inverts these resources. Instead, it places the resource into a `QUARANTINED` status, revokes the agent's permission to touch that resource ID, records the cryptographic failure receipt, and creates a high-priority incident for human engineers.

---

### 5. Secure Evidence Collection & PII/Secret Redaction Strategy

#### The Problem
In `DATABASE_SCHEMA.md` and `OBSERVABILITY.md`:
- `action_attempts` stores `request_headers`, `raw_request`, `response_headers`, `raw_response` in JSONB.
- `evidence_records` stores `payload_hash = BLAKE3(payload)`.

This creates severe regulatory and cryptographic conflicts:
1. **GDPR / CCPA Right-to-Erasure Conflict:** If an agent passes a customer's personal data (name, email, SSN) in `payload`, and PROOFRAIL hashes it into an immutable append-only hash chain, the customer's data cannot be deleted without breaking the mathematical integrity of the entire audit chain!
2. **PCI-DSS Compliance Breach:** Storing raw HTTP request/response payloads in PostgreSQL JSONB without tokenization risks persisting Primary Account Numbers (PAN) and CVVs in violation of PCI-DSS Requirement 3.
3. **Cryptographic Redaction Paradox:** If PROOFRAIL redacts PII *before* hashing, the hash does not represent the real wire request that touched the external system. If PROOFRAIL redacts *after* hashing, anyone verifying the hash from the database row will fail because the plaintext has been modified.

#### Proposed Architectural Redesign: The Two-Stream Evidence Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                      TWO-STREAM EVIDENCE ARCHITECTURE                       │
├─────────────────────────────────────────────────────────────────────────────┤
│ STREAM A: Cryptographic Wire Digest (Permanent Non-Repudiation)             │
│   • Compute BLAKE3 over canonicalized raw wire payload with tenant secret:  │
│       H_payload = BLAKE3_KEYED(CanonicalRawPayload, TenantAuditSalt)        │
│   • The plaintext raw payload is NEVER stored in the permanent database.    │
│   • The hash chain contains ONLY the irreversible cryptographic digest.     │
│   • Zero PII is committed to the immutable ledger. GDPR fully preserved.   │
├─────────────────────────────────────────────────────────────────────────────┤
│ STREAM B: Sanitized Operational View (Auditing & UI Inspection)             │
│   • Payload passes through deterministic PII/Secret Redactor Engine:        │
│       - Credit cards masked: "4111********1111"                            │
│       - API keys & Bearer tokens stripped: "[REDACTED_SECRET]"              │
│       - Emails & SSNs hashed or tokenized                                   │
│   • Stored in PostgreSQL `execution.actions.sanitized_payload` (JSONB).     │
│   • Subject to standard GDPR deletion / anonymization lifecycles.          │
├─────────────────────────────────────────────────────────────────────────────┤
│ STREAM C: Ephemeral Raw Forensic Vault (Optional Compliance Mode)           │
│   • Raw unredacted wire capture encrypted with unique envelope key (AES-GCM)│
│   • Stored in dedicated S3 bucket with strict 7-day Lifecycle Expiration.   │
│   • GDPR Erasure achieved via "Crypto-Shredding": deleting the envelope key  │
│     instantly renders the forensic capture permanently unrecoverable.       │
└─────────────────────────────────────────────────────────────────────────────┘
```

This completely resolves the conflict:
- The immutable ledger remains mathematically unbroken forever.
- No PII is embedded in immutable hash chains.
- Compliance auditors can prove whether a specific disputed payload matches `H_payload` by rehashing the original record offline.
- GDPR "Right to be Forgotten" requests are fulfilled by deleting the operational row and crypto-shredding the ephemeral vault key.

---

### 6. Threat Model for Privileged Database Access & External Anchoring

#### The Problem
In `DATABASE_SCHEMA.md` and `THREAT_MODEL.md`, PROOFRAIL relies on PostgreSQL triggers (`BEFORE UPDATE OR DELETE ON evidence_records EXECUTE FUNCTION prevent_evidence_tampering()`) as proof of audit ledger immutability.

**This is an incomplete threat boundary:**
- Any PostgreSQL superuser (`postgres`), compromised DBA account, or cloud administrator with RDS/Aurora console access can execute:
  ```sql
  ALTER TABLE evidence.evidence_records DISABLE TRIGGER ALL;
  UPDATE evidence.evidence_records SET payload_hash = '...' WHERE id = '...';
  ALTER TABLE evidence.evidence_records ENABLE TRIGGER ALL;
  ```
- Furthermore, an attacker with AWS IAM permissions can modify the underlying EBS volume, restore a modified snapshot, or alter PostgreSQL WAL archives.
- Relying solely on in-database triggers against an adversary with infrastructure access is a recognized security failure mode.

#### Proposed Threat Model Hardening

```mermaid
flowchart LR
    DBRow["PostgreSQL Evidence Row\n(Protected by DB Trigger against app-level SQLi)"] --> Merkle["Hourly Merkle Tree Builder"]
    Merkle --> KMS["Asymmetric Hardware Signing\n(AWS KMS / Cloud HSM Ed25519)"]
    KMS --> S3WORM["Immutable S3 WORM Storage\n(Object Lock  COMPLIANCE Mode)"]
    S3WORM --> PubLog["Public / Cross-Cloud Notarization\n(Sigstore Rekor / Transparency Log)"]
```

1. **Clear Scope of Database Triggers:**
   - Formally document that database triggers exist to prevent **application-level SQL injection** and **compromised runtime service accounts** from tampering with history. They do not protect against database superusers.
2. **External WORM (Write Once, Read Many) Object Lock:**
   - Every hour, PROOFRAIL aggregates evidence hashes into a Merkle tree and writes the manifest to Amazon S3 with **Object Lock in COMPLIANCE Mode**.
   - In Compliance Mode, **no IAM user, including the AWS Root Account**, can overwrite or delete the object until the retention period (e.g., 7 years) expires. AWS API prevents early deletion.
3. **Hardware Security Module (HSM) Key Isolation:**
   - The private key used to sign Merkle roots resides inside a FIPS 140-2 Level 3 Hardware Security Module (AWS KMS / CloudHSM). The private key cannot be exported or viewed by DBAs or system administrators.
4. **Third-Party Transparency Log Anchoring (Sigstore Rekor):**
   - For public non-repudiation, PROOFRAIL publishes the signed Merkle root to an append-only transparency log (such as Sigstore's Rekor). Even if an attacker completely destroys the AWS account and database, the historical cryptographic commitments remain independently verifiable on the public ledger.

---

### 7. Reconciling Conflicting Duplicate-Request API Behaviors

#### The Problem
A direct contradiction exists across the current architecture documents regarding how the API responds to duplicate requests:
- **`API_SPECIFICATION.md` (§2.1):** States that duplicate proposals return `HTTP 409 Conflict` with a problem details JSON body.
- **`ADR 0005` (§2):** States: *"If an action with the key already exists: Status SUCCESS / VERIFIED_SUCCESS: Immediately return the cached verified execution result and evidence receipt without re-executing."* (Implying `HTTP 200 OK`).
- **`DEVELOPMENT_ROADMAP.md` (M1 Acceptance Criteria):** States: *"Submitting an identical proposal within 60s returns HTTP 409 Conflict."*

If a client retries a network request after receiving a connection reset, returning HTTP 409 Conflict when the action has already succeeded breaks standard HTTP idempotency conventions and forces the client agent into an error-handling loop.

#### Proposed Architectural Reconciliation
Standardize the API strictly on the **IETF Idempotency-Key HTTP Specification (draft-ietf-httpapi-idempotency-key-header)** and RFC 9110:

```
┌────────────────────────────────────────────────────────────────────────┐
│             STANDARDIZED IDEMPOTENCY STATUS RETURN MATRIX              │
├──────────────────────────┬─────────────────────────────┬───────────────┤
│ Existing Action State    │ HTTP Response Code          │ Response Body │
├──────────────────────────┼─────────────────────────────┼───────────────┤
│ IN_PROGRESS / EXECUTING  │ HTTP 409 Conflict           │ ProblemDetail │
│                          │                             │ + Retry-After │
├──────────────────────────┼─────────────────────────────┼───────────────┤
│ PENDING_APPROVAL         │ HTTP 409 Conflict           │ ApprovalInfo  │
│                          │ + Location: /approvals/{id} │ + Retry-After │
├──────────────────────────┼─────────────────────────────┼───────────────┤
│ VERIFIED_SUCCESS         │ HTTP 200 OK                 │ Cached Result │
│                          │ + Idempotency-Replayed: true│ + Receipt     │
├──────────────────────────┼─────────────────────────────┼───────────────┤
│ REJECTED (Policy/Human)  │ HTTP 403 Forbidden          │ Cached Denial │
│                          │ + Idempotency-Replayed: true│ + Reason      │
├──────────────────────────┼─────────────────────────────┼───────────────┤
│ VERIFICATION_FAILED      │ HTTP 502 Bad Gateway        │ Verification  │
│                          │ + Idempotency-Replayed: true│ Failure Detail│
└──────────────────────────┴─────────────────────────────┴───────────────┘
```

1. **Active / In-Flight Duplicate:**
   - Return `HTTP 409 Conflict` with `Retry-After: 5` and a `Location: /api/v1/actions/{id}` header pointing to the active execution.
2. **Terminal / Completed Duplicate:**
   - Replay the **original terminal response** (HTTP 200, HTTP 403, or HTTP 502) carrying the header:
     ```http
     Idempotency-Replayed: true
     ```
   - This conforms to standard enterprise API behavior (e.g., Stripe, AWS) and allows agent retry loops to safely receive their original confirmed outcome without throwing false client exceptions.
3. **Roadmap Correction:** Update Milestone 1 acceptance criteria to explicitly require `HTTP 409` while the action is in-flight, and `HTTP 200 (Idempotency-Replayed: true)` once verified.

---

### 8. Realistic, Measurable Performance Benchmarks & Hardware Baselines

#### The Problem
`ENGINEERING_REQUIREMENTS.md` (NFR-04) and `TESTING_STRATEGY.md` claimed:
- Single-node capacity: $\ge 1,000$ concurrent actions/sec on a standard 4 vCPU / 16GB RAM node.
- $P_{95} \le 25\text{ms}$, $P_{99} \le 50\text{ms}$.

**Critique of Practical Feasibility:**
In a production deployment where every incoming action proposal requires:
1. TLS termination and JSON deserialization via Pydantic v2.
2. An atomic Redis round-trip for Tier-1 idempotency lock (`SET NX PX`).
3. An in-process CEL policy evaluation.
4. An `INSERT INTO execution.actions` over PostgreSQL connection pool with synchronous WAL write.
5. A gRPC invocation to Temporal Server to initialize and persist a durable workflow execution.

A single Python/FastAPI process on 4 vCPU will realistically max out at **250 to 400 requests/sec** before event loop latency degrades past 50ms due to PostgreSQL write transaction latency (typically 2–5ms per commit) and Temporal gRPC round-trips. Claiming 1,000 req/sec single-node without clarifying hardware, storage IOPS, and batching mechanisms is unrealistic and undermines engineering credibility.

#### Proposed Realistic Benchmark Specification

```
┌────────────────────────────────────────────────────────────────────────┐
│                 REALISTIC PERFORMANCE BENCHMARK MATRIX                 │
├────────────────────────────────┬───────────────────────────────────────┤
│ Benchmark Profile              │ Target Throughput & Latency           │
├────────────────────────────────┼───────────────────────────────────────┤
│ Profile 1: Ingress Fast-Reject │ Throughput: ≥ 2,500 req/sec           │
│ (Schema / CEL Policy Rejection)│ Latency: P95 ≤ 8ms, P99 ≤ 15ms        │
│                                │ Bottleneck: CPU (Pydantic / CEL)      │
├────────────────────────────────┼───────────────────────────────────────┤
│ Profile 2: Single-Node Ingress │ Throughput: 300 – 450 req/sec         │
│ (FastAPI + Redis + DB + Temporal) Latency: P95 ≤ 35ms, P99 ≤ 65ms     │
│                                │ Bottleneck: PostgreSQL WAL & Temporal │
├────────────────────────────────┼───────────────────────────────────────┤
│ Profile 3: Horizontal Cluster  │ Throughput: 1,500 – 2,000 req/sec     │
│ (5 Web Pods + PgBouncer + RDS) │ Latency: P95 ≤ 40ms, P99 ≤ 80ms       │
│                                │ Bottleneck: Aurora Primary Writer     │
├────────────────────────────────┼───────────────────────────────────────┤
│ Profile 4: Cryptographic Hash  │ Throughput: ≥ 75,000 hashes/sec       │
│ (In-memory BLAKE3 Tree Hashing)│ Bottleneck: CPU SIMD/AVX2 instructions │
└────────────────────────────────┴───────────────────────────────────────┘
```

#### Defined Hardware & Infrastructure Test Baseline
To ensure reproducibility in CI benchmarks, performance tests must specify:
- **Compute:** AWS `c6i.xlarge` (4 vCPU, 8 GB RAM, Intel Xeon 8375C @ 3.5GHz) for web/worker pods.
- **Database:** AWS Aurora PostgreSQL Serverless v2 (min 4 ACUs, max 16 ACUs) or RDS `db.r6g.xlarge` with 3,000 Provisioned IOPS (gp3/io2) on NVMe storage.
- **Cache:** AWS ElastiCache Redis `cache.m6g.large` (2 vCPU, 6.38 GB RAM).
- **Network:** AWS VPC with 10 Gbps enhanced networking between compute and persistence tiers.

---

### 9. Formal State Machine Specification: Non-Overlapping Invariants

#### The Problem
Across `SYSTEM_DESIGN.md`, `EXECUTION_LIFECYCLE.md`, and `VERIFICATION_AND_RECOVERY.md`, the operational states `VERIFIED_SUCCESS`, `INDETERMINATE`, `VERIFICATION_FAILED`, and `MANUAL_INTERVENTION_REQUIRED` exhibit overlapping interpretations:
- If an HTTP connection severs during mutation, is the state immediately `INDETERMINATE` or `VERIFYING`?
- When does an `INDETERMINATE` state become `VERIFICATION_FAILED`?
- Can an action stay in `INDETERMINATE` indefinitely?

#### Proposed Formal State Invariant Table

| State Name | State Category | Preconditions & Entry Trigger | Allowed Transitions | Invariant Guarantee |
| :--- | :---: | :--- | :--- | :--- |
| **`MUTATION_APPLIED`** | Transient | External target returned HTTP 2xx to Phase 1 call. Mutation is presumed delivered but unverified. | $\to$ `VERIFYING` | External API accepted request; ground truth not yet confirmed. |
| **`INDETERMINATE`** | Transient | Network socket severed, timeout reached, or HTTP 502/504 received during Phase 1 call. | $\to$ `VERIFYING` | It is unknown whether target system processed the mutation. Blind retries are strictly forbidden. |
| **`VERIFYING`** | Transient | Phase 2 probe actively polling or querying external ground-truth state. | $\to$ `VERIFIED_SUCCESS`<br>$\to$ `VERIFICATION_FAILED` | Out-of-band read queries in flight. Maximum duration bounded by `probe_timeout_seconds`. |
| **`VERIFIED_SUCCESS`** | **Terminal** | Independent Phase 2 probe confirmed target state matches expected outcome assertion. | *Terminal (None)* | Authoritative ground truth confirmed. Evidence row appended and signed. Verified receipt available. |
| **`VERIFICATION_FAILED`**| Non-Terminal | Phase 2 probe completed and proved target state does NOT match assertion, or probe deadline expired. | $\to$ `RECOVERING`<br>$\to$ `MANUAL_INTERVENTION` | External state mismatch confirmed. Automatically initiates compensation or quarantine. |
| **`RECOVERING`** | Transient | Compensating saga or inverse transaction actively executing against target. | $\to$ `RECONCILED`<br>$\to$ `MANUAL_INTERVENTION` | Automated rollback in progress. Retried under idempotent backoff policies. |
| **`RECONCILED`** | **Terminal** | Compensating transaction succeeded; inconsistent state neutralized or rolled back safely. | *Terminal (None)* | Failure was safely contained and reversed. Audit evidence sealed with compensation details. |
| **`MANUAL_INTERVENTION_REQUIRED`**| **Quarantined / Suspended (Non-Terminal)**| Compensating transaction failed, verification timed out, resource quarantined by policy, or unexpected fatal error during recovery. | $\to$ `VERIFYING`, `RECOVERING`, or `RECONCILED` *(by authorized human operator only via `OPERATOR_REVERIFY`, `OPERATOR_COMPENSATE`, or `OPERATOR_RECONCILE_MANUAL`)* | Resource locked; automated worker polling halted; on-call engineer alerted with forensic package. |

---

### 10. Audit of Additional Cross-Document Contradictions

#### Contradiction A: Payload Storage Offloading Missing from Schema
- **The Issue:** `ADR 0006` states: *"Large payloads (>64KB) are compressed and offloaded to S3-compatible blob storage with their BLAKE3 digest retained in the primary ledger."* However, in `DATABASE_SCHEMA.md`, the `execution.actions` table defines only `payload JSONB NOT NULL` with no column for `payload_storage_uri`, `is_offloaded BOOLEAN`, or payload compression metadata.
- **Correction Required:** Add `payload_storage_uri VARCHAR(1024)` and `payload_compressed BOOLEAN DEFAULT FALSE` to `execution.actions` in `DATABASE_SCHEMA.md`.

#### Contradiction B: Synchronous vs. Asynchronous API Execution Semantics
- **The Issue:** `API_SPECIFICATION.md` (§2.1) shows an `HTTP 200 OK` synchronous response for `POST /api/v1/actions/propose` when an action completes and verifies immediately. However, `SYSTEM_DESIGN.md` and `EXECUTION_LIFECYCLE.md` state that all actions dispatch Temporal workflows. If an action dispatches a Temporal workflow and waits for worker polling, mutation, and verification, holding open an HTTP connection for synchronous execution risks API gateway timeouts (e.g., 30s ALB timeouts) and exhausts FastAPI connection pools under load.
- **Correction Required:** Mandate that `POST /api/v1/actions/propose` **always** returns `HTTP 202 Accepted` with a workflow tracking handle by default. Provide an optional query parameter `?wait_timeout_seconds=5` that holds the connection for up to 5 seconds via Temporal workflow result polling, but cleanly falls back to HTTP 202 if execution exceeds 5 seconds.

#### Contradiction C: Tenant Sequential Hash-Chain Lock Contention
- **The Issue:** `ADR 0006` specifies that each evidence record links to the previous block hash ($H_{i-1}$) within a tenant partition. Sequentially updating a single tenant's hash chain requires acquiring a tenant-level advisory lock (`pg_advisory_xact_lock`) on every action. If a single tenant issues 500 actions/sec, all 500 actions must serialize through that single lock, creating massive database lock queueing and thread starvation.
- **Correction Required:** Decouple action completion from hash-chain sealing:
  - Workflows record individual signed event records with their own payload digests into an unchained staging table (`evidence.pending_events`).
  - A high-throughput background micro-batch committer running at 100ms intervals acquires the tenant lock once, chains all pending events in the batch into a single sequential block, and commits them in bulk. This increases per-tenant evidence throughput by 20x.

#### Contradiction D: MCP Protocol Timeout vs. Long-Running Approvals
- **The Issue:** `ADR 0007` and `API_SPECIFICATION.md` specify exposing PROOFRAIL actions as Model Context Protocol (MCP) tools for Claude Desktop and Cursor. However, MCP tool calls expect an immediate tool return string. If an action requires human approval that takes 4 hours, holding open the MCP stdio/SSE connection causes client timeouts or hangs the LLM's conversation context.
- **Correction Required:** Specify that when an action enters `PENDING_APPROVAL`, the PROOFRAIL MCP adapter immediately returns a structured intermediate tool response:
  ```json
  {
    "status": "SUSPENDED_FOR_APPROVAL",
    "approval_id": "appr_98214",
    "message": "Action 'stripe.charges.refund' requires human authorization under policy 'pol_finance_01'. Proposal suspended. Operator has been alerted. Action tracking token: '7b82c16a...'."
  }
  ```
  The MCP host receives clean, immediate completion. When the approval resolves, PROOFRAIL notifies the user/agent out-of-band via webhook or the dashboard, allowing the agent to resume its task in a subsequent turn.

---

## Conclusion & Proposed Document Amendments

The findings in this review do not invalidate PROOFRAIL's vision; rather, they harden it into an enterprise-grade, defensible AI infrastructure platform.

Upon approval of this review, the following documents will be updated in place:
1. **`ADR/0005-idempotency-and-duplicate-suppression.md`**: Update with client invocation keys, fencing tokens, and lease renewal.
2. **`ADR/0006-cryptographic-tamper-evident-evidence-log.md`**: Update with Two-Stream PII architecture and batched micro-committers.
3. **`ARCHITECTURE.md` & `ENGINEERING_REQUIREMENTS.md`**: Clarify external execution boundaries and realistic performance profiles.
4. **`SYSTEM_DESIGN.md` & `EXECUTION_LIFECYCLE.md`**: Update state machine invariant definitions and MCP suspension protocol.
5. **`DATABASE_SCHEMA.md`**: Add fencing tokens, payload storage URIs, and compensation classification enums.
6. **`API_SPECIFICATION.md`**: Reconcile HTTP 409 vs. HTTP 200 `Idempotency-Replayed` responses.
7. **`VERIFICATION_AND_RECOVERY.md`**: Implement the 3-tier Compensation Safety Taxonomy.
8. **`THREAT_MODEL.md` & `SECURITY_MODEL.md`**: Add superuser threat boundaries and WORM S3 anchoring.
9. **`TESTING_STRATEGY.md` & `DEVELOPMENT_ROADMAP.md`**: Align acceptance criteria and benchmark specifications.

