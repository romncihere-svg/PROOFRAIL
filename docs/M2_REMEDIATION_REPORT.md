# PROOFRAIL — Milestone 2 Remediation Report: Authoritative Execution Control & Relational Security

## 1. Executive Summary

This remediation report documents the complete resolution of the architectural and security review findings on **Milestone 2 (M2) — Transactional Execution Control**:

1. **Restricted Generic State Transitions:**
   - The generic transition endpoint (`POST /api/v1/executions/{action_id}/transitions`) strictly rejects transitions to operational or execution-result states (`AUTHORIZED`, `QUEUED`, `DISPATCHING`, `DISPATCHED`, `AWAITING_VERIFICATION`, `SUCCEEDED`, `FAILED`, `UNKNOWN`) with HTTP 409 `INVALID_STATE_TRANSITION`.
   - The endpoint strictly permits cancellation only (`CANCELLED`), requiring callers to hold `Permission.ACTIONS_CANCEL` and verifying that the target action remains in a cancellable lifecycle state (`PROPOSED`, `AUTHORIZED`, `QUEUED`).
   - Actions in active dispatch (`DISPATCHING`) or terminal states cannot be cancelled via the generic endpoint.
   - Worker-controlled operational state transitions remain confined to trusted service workflows (`lease/acquire`, `lease/renew`, `lease/release`, `dispatch/outcome`) requiring authenticated worker identity, current lease, and fencing tokens.

2. **Authoritative 12-Condition Central Dispatch Gate:**
   - The central dispatch gate (`GET /api/v1/executions/{action_id}/dispatch/gate`) validates all 12 authoritative database boundary conditions using pessimistic row locking (`SELECT ... FOR UPDATE`):
     1. Action exists in authenticated tenant.
     2. Authoritative authorization reference is present (`authorization_ref IS NOT NULL`).
     3. Action lifecycle state is eligible (`AUTHORIZED`, `QUEUED`, `DISPATCHING`).
     4. Action execution window is not expired (`expires_at IS NULL OR expires_at > now`).
     5. Authenticated worker owns active lease (`action.worker_id == principal.principal_id`).
     6. Monotonic fencing token matches active action token (`action.last_fencing_token == fencing_token`).
     7. Worker lease has not expired (`lease_expires_at IS NOT NULL AND lease_expires_at > now`).
     8. Exactly one corresponding dispatch outbox record exists (`len(outbox_records) == 1`).
     9. Outbox status is eligible for dispatch (`PENDING` or `DISPATCHING`).
     10. Outbox tenant ID and action ID strictly match the action's relational keys.
     11. Outbox fencing token matches active action token when leased.
     12. No terminal, cancelled, failed, or ambiguous condition exists on either action or outbox.
   - Fail-closed design ensures invalid dispatch attempts are denied before any external action attempt. Documented that this gate coordinates database dispatch eligibility; the Milestone 3 Egress Boundary enforces immutable wire validation at the physical network transmission point.

3. **Authorization Role Policy Alignment:**
   - Aligned Python role-permission mapping with the M1 PL/pgSQL stored procedure `identity.verify_admin_authorization()`.
   - The stored procedure strictly permits only `admin` (tenant admin) and `org_admin` (organization admin) to authorize actions.
   - Removed `Permission.ACTIONS_AUTHORIZE` from `Role.OPERATOR` and `Role.SECURITY_LEAD` in `src/proofrail/identity/permissions.py`.
   - `Permission.ACTIONS_AUTHORIZE` is exclusively assigned to `Role.ADMIN` and `Role.ORG_ADMIN`. AI agents are strictly barred via `AGENT_PROHIBITED_PERMISSIONS`.

4. **Outbox Access Restriction & Payload Minimization:**
   - Separated general action read access (`actions:read`) from dispatch intent polling.
   - `GET /api/v1/executions/outbox/pending` strictly requires an authenticated worker agent (`principal.principal_type == "agent"`) holding `Permission.ACTIONS_DISPATCH`.
   - Human users, auditors, and non-worker agents are rejected with HTTP 403 Forbidden.
   - Minimizes exposed fields in `DispatchOutboxItemResponse`: exposes only `id`, `tenant_id`, `action_id`, `fencing_token`, `status`, `retry_count`, `max_retries`, `next_attempt_after`, and `created_at`.
   - Raw dispatch `payload` is strictly excluded from responses to eliminate data leakage.

5. **Tenant-Aware Child Relational Integrity (Migration `0011`):**
   - Forward migration `0011_m2_child_integrity.py` completed tenant-aware child foreign keys:
     - `execution.action_attempts`: added column `tenant_id UUID NOT NULL` referencing `identity.tenants (id) ON DELETE RESTRICT`. Replaced single-column FK with composite `(tenant_id, action_id) REFERENCES execution.actions (tenant_id, id) ON DELETE CASCADE`. Upgraded RLS policy from indirect parent subquery to direct `tenant_id` evaluation with forced RLS.
     - `approval.approval_requests`: replaced single-column FK with composite `(tenant_id, action_id) REFERENCES execution.actions (tenant_id, id) ON DELETE CASCADE`.
     - `recovery.quarantined_entities`: replaced single-column FK with composite `(tenant_id, action_id) REFERENCES execution.actions (tenant_id, id) ON DELETE CASCADE`.
   - Updated SQLAlchemy models and relationships with composite `ForeignKeyConstraint` and multi-column `primaryjoin` expressions.
   - Added real PostgreSQL integration tests proving that cross-tenant child insertions are rejected by database foreign keys.

6. **Non-Destructive Migration Behavior & Historical Attempt Preservation:**
   - Removed destructive `DELETE FROM execution.action_attempts WHERE tenant_id IS NULL;` statement from migration `0011_m2_child_integrity.py`.
   - Replaced with non-destructive backfill: `UPDATE execution.action_attempts a SET tenant_id = act.tenant_id FROM execution.actions act WHERE a.action_id = act.id;`.
   - Added explicit pre-flight orphan validation: queries `SELECT count(*) FROM execution.action_attempts WHERE tenant_id IS NULL;`. If unmatched records exist, aborts migration with an explicit `RuntimeError` before `NOT NULL` constraint application.
   - Preserves complete execution audit trails; transactional DDL rolls back cleanly if unmatched records are detected, leaving the database recoverable.

7. **Verifiable Authorization References & Immutability Ledger:**
   - Replaced non-empty string check in Central Dispatch Gate with authoritative verification against `execution.authorization_evidence`.
   - Created `execution.authorization_evidence` table linking verified M1 authorization assertion nonces directly to action lifecycle evidence with composite foreign keys, tenant scoping, and active admin caller validation.
   - Created PostgreSQL database trigger `trg_protect_action_authorization_ref` on `execution.actions` enforcing that `authorization_ref` is strictly immutable once assigned, can only be assigned during transitions to `AUTHORIZED`, and must match pre-committed evidence.

8. **Authorization Evidence Trust-Boundary Remediation (Migration `0012_m2_auth_trust_boundary`):**
   - **Revoked Direct Application Authority:** Revoked direct `INSERT, UPDATE, DELETE` permissions on `execution.authorization_evidence` from `proofrail_app`. The application role retains strictly `SELECT` permissions.
   - **Trusted Database Recording Function:** Implemented `execution.record_authorization_evidence(...)` (`SECURITY DEFINER`, owned by `proofrail_migrator`), executable by `proofrail_app`:
     - Verifies target action lifecycle state (`PROPOSED`), unexpired window, and tenant boundary.
     - Authoritatively recomputes canonical operation digest from the database row attributes.
     - Directly calls `identity.verify_admin_authorization(p_auth_token, 'authorize_action', v_expected_digest, p_tenant_id)`.
     - Cross-checks `identity.consumed_assertion_nonces` to confirm the consumed nonce belongs to the verified action and caller.
     - Atomically records the immutable evidence record into `execution.authorization_evidence`.
     - Returns the authoritative reference `key_id:nonce`.
   - **Non-Cascading Evidence Retention (`ON DELETE RESTRICT`):**
     - Replaced `ON DELETE CASCADE` on `execution.authorization_evidence (nonce)` with `ON DELETE RESTRICT` (`fk_auth_evidence_consumed_nonce`).
     - Direct `DELETE` on consumed nonces referenced by authorization evidence is blocked by PostgreSQL foreign key constraint.
     - Implemented `execution.purge_expired_consumed_nonces(interval)` retention policy function that cleans up expired assertion nonces while strictly preserving nonces referenced by `execution.authorization_evidence`.
   - **Fail-Closed Immutability Trigger:** Strengthened `execution.protect_action_authorization_ref()` BEFORE UPDATE trigger to prohibit transitioning to `AUTHORIZED` with a `NULL` `authorization_ref`, requiring that any assignment from `NULL` matches a pre-recorded row in `execution.authorization_evidence`.

9. **Nonce Retention Security & Authority Boundary (Migration `0013_m2_nonce_retention_security`):**
   - **Restricted Purge Authority:** Revoked `EXECUTE` on `execution.purge_expired_consumed_nonces(interval)` from `proofrail_app`, `proofrail_auth`, and `PUBLIC`. Cleanup execution is restricted exclusively to the dedicated maintenance role (`proofrail_migrator`). Ordinary runtime and agent callers cannot invoke nonce cleanup.
   - **Strictly Bounded Retention Semantics:** Implemented strictly bounded retention parameter validation. Rejects negative intervals, zero intervals (violating the minimum safety buffer), and intervals outside `[1 hour, 365 days]` with `check_violation`.
   - **Independent Expiration Enforcement:** Purge deletion independently enforces `can.expires_at < clock_timestamp()` in addition to the retention buffer `can.expires_at < (clock_timestamp() - p_retention_window)`, guaranteeing that unexpired nonces can never be deleted regardless of caller parameters.
   - **Immutable Evidence Preservation:** `NOT EXISTS (SELECT 1 FROM execution.authorization_evidence ae WHERE ae.nonce = can.nonce)` strictly protects all nonces referenced by authorization evidence.
   - **Independent Application Role Boundary:** `execution.record_authorization_evidence(...)` remains independently executable by `proofrail_app` and `proofrail_migrator` (with `PUBLIC` execute explicitly revoked), preserving the trusted authorization verification boundary.

10. **Fail-Closed Security Downgrade & Comprehensive Downgrade Review (Migration `0014_m2_fail_closed_downgrade`):**
   - **Vulnerability in Previous Downgrade:** Migration `0013`'s previous `downgrade()` restored the vulnerable migration 0012 purge implementation and re-granted `EXECUTE` back to `proofrail_app`. Similarly, `0012`'s previous `downgrade()` re-granted `INSERT` on `execution.authorization_evidence` to `proofrail_app` and restored `ON DELETE CASCADE`.
   - **Fail-Closed Downgrade Implementation:** Replaced vulnerable downgrade implementations in `0014_m2_fail_closed_downgrade.py`, `0013_m2_nonce_retention_security.py`, and `0012_m2_auth_trust_boundary.py` with strictly fail-closed logic:
     - **Purge Authority Preserved:** Under no circumstances is `EXECUTE` on `execution.purge_expired_consumed_nonces(interval)` restored to `proofrail_app`, `proofrail_auth`, or `PUBLIC`.
     - **Purge Bounds Preserved:** Retention bounds `[1 hour, 365 days]` and rejection of negative/zero intervals are strictly preserved across downgrade.
     - **Clock Expiration Preserved:** Independent `can.expires_at < clock_timestamp()` deletion condition is strictly preserved.
     - **Evidence Preservation:** Deletion exclusion for nonces referenced by `execution.authorization_evidence` is strictly preserved.
     - **Evidence Table Privileges:** `proofrail_app` retains `SELECT` only; `INSERT, UPDATE, DELETE` are never granted during rollback.
     - **Non-Cascading Foreign Key:** `fk_auth_evidence_consumed_nonce` strictly remains `ON DELETE RESTRICT` (never reverts to `CASCADE`).
   - **Comprehensive M2 Downgrade Audit:** Verified that all M2 migration downgrades (0009 through 0014) maintain database consistency and do not introduce privilege escalations or cascade deletions.
   - **Real PostgreSQL Downgrade Security Tests:** Added `tests/integration/test_migration_downgrade_security.py` directly exercising downgrade transitions to 0013 and 0012 on live PostgreSQL, validating function ACLs, function definitions, table privileges, and foreign key rules before, during, and after migration rollback.

11. **Authorization Evidence Cascade Protection (Migration `0015_m2_protect_auth_evidence`):**
   - **Non-Cascading Action Deletion:** Replaced `ON DELETE CASCADE` on `fk_auth_evidence_tenant_action` with `ON DELETE RESTRICT`. Deleting an action referenced by authorization evidence is strictly blocked by the database.
   - **Non-Cascading Consumed Nonce Deletion:** Enforced `ON DELETE RESTRICT` on `fk_auth_evidence_consumed_nonce`. Deleting a consumed assertion nonce referenced by authorization evidence is strictly blocked by the database.
   - **Append-Only Ledger Privileges:** `proofrail_app` retains strictly `SELECT` permissions on `execution.authorization_evidence`; `INSERT`, `UPDATE`, `DELETE`, and `TRUNCATE` are strictly revoked.
   - **SQLAlchemy Model Referential Alignment:** Removed `cascade="all, delete-orphan"` from `Action.authorization_evidence` relationship in `src/proofrail/infrastructure/database/models/execution.py`, and updated `AuthorizationEvidence.__table_args__` foreign keys to `ondelete="RESTRICT"`.
   - **Preserved Nonce Retention Cleanup:** `execution.purge_expired_consumed_nonces(interval)` safely purges eligible, unreferenced expired nonces while strictly preserving nonces referenced by `execution.authorization_evidence`.
   - **Fail-Closed Downgrade:** Migration downgrade strictly preserves `ON DELETE RESTRICT` on both foreign keys and maintains least-privilege table permissions, guaranteeing that rollback never restores cascading deletion.

12. **Worker Lease Release Restricted to QUEUED (P0 Security Remediation 02):**
   - **Exclusive Surrender Semantics:** A worker lease release (`POST /api/v1/executions/{action_id}/lease/release`) strictly surrenders the active lease and returns the action to `QUEUED`.
   - **Terminal & Outcome Bypasses Blocked:** Attempts to use the lease-release endpoint to report `SUCCEEDED`, `FAILED`, `UNKNOWN`, `CANCELLED`, or `EXPIRED` are rejected with HTTP 409 `INVALID_STATE_TRANSITION`.
   - **Dedicated Outcome Reporting:** Execution outcomes (`SUCCEEDED`, `FAILED`, `UNKNOWN`) must strictly be reported via the dedicated endpoint (`POST /api/v1/executions/{action_id}/dispatch/outcome`).
   - **Transactional Integrity:** A valid release verifies authenticated worker identity, validates the active fencing token, clears `worker_id` and `lease_expires_at`, sets `status = QUEUED`, updates concurrency `version = version + 1`, and returns the dispatch outbox item to `PENDING` within a pessimistic row-locked transaction.

13. **Authenticated Agent & Environment Authorization at Submission (P0 Security Remediation 03 & Fail-Closed Scoping):**
   - **Identity Derivation & Anti-Impersonation:** For authenticated agent principals, initiating agent identity is strictly derived from the authenticated principal (`principal.principal_id`). Caller-supplied `agent_id` is validated against the authenticated agent; mismatched identity submissions are rejected with HTTP 403 `ACCESS_DENIED` ("Agent impersonation rejected").
   - **Fail-Closed Unscoped Agent Rejection:** If both the authenticated API-key principal's `environment_id` and the registered agent's `environment_id` are NULL, the submission is strictly rejected with HTTP 403 `ACCESS_DENIED`. NULL is never silently interpreted as tenant-wide environment authorization; tenant-wide agent execution requires explicit authorization not granted by default.
   - **Conflicting Environment Scopes:** Submissions where the API-key environment scope and the registered-agent environment scope conflict are strictly rejected with HTTP 403 `ACCESS_DENIED`.
   - **Environment Scoping & Tenant Boundary:** Validates that when either credential or agent environment scope is set, it matches `request.environment_id`. Validates that the target environment exists and belongs to the active tenant (`env.tenant_id == tenant_id`), accurately conforming to the database schema (`identity.environments` has no active/inactive status column).
   - **Human Submission Workflow:** Preserves legitimate human operator submission workflows requiring `Permission.ACTIONS_PROPOSE` within the tenant and target environment, while verifying that the selected agent and target environment exist and belong to the active tenant.
   - **Pre-Execution & Pre-Replay Authorization Gate:** Authorization and relational integrity checks are executed strictly before creating actions, dispatch outbox rows, or pending audit events, and strictly before evaluating idempotent replays, preventing unauthorized principals from probing or acquiring replayed execution state.

14. **Fail-Closed JWT Revocation Enforcement (P0 Security Remediation 04 & Distinction of Outage vs Invalid Credentials):**
   - **Fail-Closed Revocation Lookup & 503 Distinction:** In `authenticate_human_token()`, token revocation checking against Redis is strictly fail-closed. If Redis is unreachable, times out, raises `ConnectionError`, `TimeoutError`, `ResponseError`, or any exception, or if `redis_client` is None, authentication raises `AuthenticationServiceUnavailableError` (HTTP 503 `AUTHENTICATION_SERVICE_UNAVAILABLE`). Infrastructure failures are never converted into successful authentication or confused with invalid credentials.
   - **Non-None Blacklist Existence Semantics:** Revocation evaluation uses strict non-None identity checks (`is_revoked is not None`) rather than truthiness. If Redis contains any non-None entry (such as `b""`, `""`, or `b"revoked"`), the token is strictly rejected with `AuthenticationError` (HTTP 401 `AUTHENTICATION_FAILED`).
   - **Credential Rejection (HTTP 401):** Invalid signature, expired tokens, missing/empty JTIs, and revoked tokens consistently produce HTTP 401 Unauthorized.
   - **Information Leakage Prevention:** Redis failure error responses return controlled, generic messages ("Authentication service unavailable: unable to verify token revocation status") without leaking Redis hostnames, ports, credentials, or internal topology.
   - **No Fallback / Bypass:** Authentication failures never fall back to `dev-fallback-user` or bypass authentication in any environment.

15. **Expired DISPATCHING Lease Recovery, Ambiguous Quarantine & Isolated Cross-Tenant Discovery (P0 Security Remediation 05):**
   - **Pessimistic Expired Lease Detection:** Implemented `recover_expired_leases()` in `src/proofrail/execution/service.py` detecting actions in `DISPATCHING` where `lease_expires_at <= clock_timestamp()`.
   - **Transaction-Level Locking:** Uses `.with_for_update(skip_locked=True)` on `execution.actions` and `.with_for_update()` on `execution.dispatch_outbox` to prevent race conditions or duplicate processing between concurrent recovery workers and multi-instance deployments.
   - **Quarantine to UNKNOWN & AMBIGUOUS:** Stranded actions transition to `UNKNOWN` and outbox records transition to `AMBIGUOUS`. Actions are never automatically returned to `QUEUED` or `PENDING` because external side-effects may have already occurred; they remain quarantined until trusted reconciliation resolves them.
   - **Cleared Lease Ownership & Preserved Fencing History:** Clears `worker_id = None` and `lease_expires_at = None`, increments concurrency version (`version = version + 1`), and strictly preserves `last_fencing_token` (never decremented, reseeded, or reset).
   - **Durable Audit Evidence & Error Metadata:** Records detailed recovery reasons in action `error_summary` and structured `failure_metadata` (`recovery_reason = "LEASE_EXPIRED_DISPATCHING"`), and emits a durable `PendingEvent` with `event_type = "LEASE_EXPIRED_RECOVERED"` with cryptographic payload hashes.
   - **Durable, Fair Database-Backed Discovery with Round-Robin Cursor:** Implemented `execution.discover_expired_lease_tenants(p_limit)` with persistent round-robin cursor stored in `execution.fencing_coordination` (`lease_recovery_cursor`). Prevents tenant starvation when earlier tenants fail recovery by paginating strictly past the cursor and wrapping around deterministically. Survives process restart and coordinates concurrent instances via pessimistic row-level locking (`FOR UPDATE`).
   - **Privilege Separation & Dedicated Recovery Runtime Role (`proofrail_recovery`):** Discovery execution is granted exclusively to a dedicated runtime database role (`proofrail_recovery`) and strictly revoked from `proofrail_app` and `PUBLIC`. The ordinary application role cannot enumerate cross-tenant identifiers without tenant context. `proofrail_recovery` has zero direct table privileges on `execution.actions` and no `BYPASSRLS`. Connection pools are isolated: discovery executes on the recovery engine, while tenant recovery mutations execute under `proofrail_app` with forced RLS and tenant context.
   - **Periodic Multi-Tenant Background Sweep & Lifespan Architecture:** Implemented `LeaseRecoveryWorker` in `src/proofrail/execution/recovery.py`. Integrates with FastAPI `lifespan` in `src/proofrail/main.py` with graceful startup and cancellation before database disposal.
   - **Stale Worker Rejection & Outbox Exclusion:** Workers holding expired leases cannot submit outcomes, renew leases, or pass the dispatch gate (strictly rejected with HTTP 409 `STALE_WORKER`). Quarantined actions in `UNKNOWN`/`AMBIGUOUS` are strictly excluded from dispatch outbox polling.

16. **Unique Worker Instance Identity and Lease Ownership (P1 Remediation 01 — Fork-Safe & Service-Validated):**
    - **Separation of Principal and Process Instance:** Decoupled authenticated agent identity (`worker_id`, representing the agent principal) from individual worker process identity (`worker_instance_id`, representing the specific OS process lifetime).
    - **Fork-Safe & Thread-Safe Process Instance Lifecycle Management:** Implemented `WorkerInstanceIdentity` in `src/proofrail/execution/worker_identity.py`:
      - Generates cryptographically random instance identifiers (`wrk-inst-<hex>`) via `secrets.token_hex(16)`.
      - Tracks owner process ID (`_owner_pid = os.getpid()`). On every `get_instance_id()`, verifies that current OS PID matches owner PID; if mismatched (e.g., following `os.fork()`), automatically invalidates the inherited cache and generates a fresh identity.
      - Implements double-checked locking with `threading.Lock` to guarantee thread safety during concurrent first-time access.
      - Registers `os.register_at_fork(after_in_child=...)` on platforms supporting it to clear cached identity and reinitialize thread locks in child processes.
      - Supports explicit instance rotation across restarts (`rotate_instance_id()`) and provides client process binding.
    - **Database Migration (`0017_p1_worker_instance_identity`):** Added nullable `worker_instance_id VARCHAR(128)` column to `execution.actions` and `execution.action_attempts` with clean fail-closed migration rollback.
    - **Anti-Impersonation & Lease Recording:** Lease acquisition strictly records both `action.worker_id = principal.principal_id` (authenticating the agent) and `action.worker_instance_id = resolved_instance_id` (authenticating the process instance). Caller cannot supply or spoof `worker_id`.
    - **Instance Concurrency Protection:** If another worker instance belonging to the same agent attempts to acquire an active lease, it is rejected with HTTP 409 `LEASE_CONFLICT`. Multiple processes under the same credentials can no longer share or hijack leases.
    - **Instance Ownership Enforcement:** Lease renewal, lease release, central dispatch gate verification, and dispatch outcome reporting strictly require matching authenticated agent principal, matching worker instance identity, and valid fencing token. Stale or mismatched instances are rejected with HTTP 409 `STALE_WORKER`.
    - **Service-Layer Dispatch-Gate Validation:** Direct service calls to `verify_dispatch_eligibility()` validate `worker_instance_id` format via `validate_worker_instance_id()` at the top of Condition 5 before checking worker assignment, returning fail-closed `(False, "Invalid worker instance identity: ...")` for malformed, oversized (>128), or whitespace-only values. All 5 execution service methods independently validate worker instance identity.
    - **Documented Expired Lease Takeover Policy:** When a lease is in `DISPATCHING` but expired (`lease_expires_at <= now`), an authorized worker instance can take over the lease:
      - Atomically updates `action.worker_id` and `action.worker_instance_id` to the new worker.
      - Advances the monotonic fencing token via `execution.next_fencing_token()`, immediately fencing out the expired worker instance.
      - Emits a durable `PendingEvent` audit record with `event_type = "LEASE_EXPIRED_TAKEOVER"`.
    - **Removal of Shared Fallbacks & Strict Fail-Closed Validation:** Completely removed shared fallbacks (`default-{principal_id}`), derivation from agent ID, legacy request `worker_id` substitution, and static environment overrides. Explicit, valid worker instance identity (`1..128` characters matching `^[a-zA-Z0-9_\-\.:]{1,128}$`) is required on all 5 lease endpoints (`acquire`, `renew`, `release`, `dispatch/gate`, `outcome`), failing closed with HTTP 422 `INVALID_WORKER_INSTANCE` when missing, empty, or malformed.
    - **Fail Closed for Legacy NULL-Instance Leases:** Active legacy leases in `DISPATCHING` with NULL `worker_instance_id` cannot be renewed, released, passed through the dispatch gate, or have outcomes reported (strictly rejected with HTTP 409 `STALE_WORKER` or gate ineligibility). Expired legacy leases can only be taken over after expiry (`lease_expires_at <= now`) with monotonic fencing token advancement.
    - **Fail-Closed Handling of Missing Lease Expiry (P1-01 Final Correction & Migration `0018`):**
      - Actions in `DISPATCHING` with NULL `lease_expires_at` can never be acquired or taken over by any worker (rejected with HTTP 409 `INCONSISTENT_LEASE_STATE`). Missing expiry is never treated as an expired lease; worker ownership and fencing tokens remain completely untouched.
      - Worker renewal and outcome reporting fail closed if `lease_expires_at` is NULL (`StaleWorkerError`, HTTP 409).
      - Migration `0018_p1_missing_expiry_recovery` upgrades `execution.discover_expired_lease_tenants()` so that tenants with `DISPATCHING` actions where `a.lease_expires_at IS NULL OR a.lease_expires_at <= clock_timestamp()` are discovered and swept.
      - Stranded actions with NULL expiry are quarantined to `UNKNOWN` and outboxes to `AMBIGUOUS`, lease ownership is cleared, fencing tokens are preserved, `failure_metadata["recovery_reason"] = "MISSING_LEASE_EXPIRY_DISPATCHING"` is recorded, and durable audit evidence is emitted to `evidence.pending_events`.

17. **Complete Semantic Idempotency Fingerprint, Exact Payload Semantics, & Float Precision Preservation (P1 Remediation 02 — Final Correction):**
    - **10-Field Semantic Canonical Envelope:** In `src/proofrail/execution/fingerprint.py`, `compute_request_fingerprint()` encompasses all 10 semantically meaningful action request parameters: `action_type`, `target_system`, `environment_id`, `agent_id`, `invocation_id`, `payload`, `expected_outcome`, `risk_score`, `correlation_id`, and `expires_in_seconds`.
    - **Exact Payload Semantics & Deterministic Normalization:**
      - Exact Payload String Preservation: whitespace in arbitrary JSON payload string values (e.g. commands, paths, tokens) and dictionary keys is strictly preserved without stripping.
      - Dictionary Ordering: dictionary keys are stringified and sorted lexicographically for deterministic hashing without key stripping.
      - Lists & Collections: preserved sequences with list ordering preserved; sets sorted deterministically.
      - UUID Typing: genuine `UUID` objects normalize to lowercase hyphenated string (`str(val).lower()`). Arbitrary opaque strings are never reinterpreted as UUIDs merely because they resemble UUID syntax.
      - Top-Level Field Semantics: `action_type`, `target_system`, `invocation_id`, and `correlation_id` trim leading/trailing whitespace according to documented field semantics; `environment_id` and `agent_id` normalize as top-level UUIDs.
      - Expected Outcome: identical conservative canonicalization applies to `expected_outcome`.
      - Numeric Precision: removed lossy `round(val, 10)`; distinct non-integral floats are preserved with full IEEE 754 precision without rounding (e.g. risk scores `0.12345678901` vs `0.12345678902` produce distinct fingerprints); integral floats normalize identically (`1` == `1.0`); negative zero consistently normalizes to `0` (`-0.0` == `0.0` == `0`).
    - **Explicit Database Fingerprint Versioning (Migration `0019_p1_fingerprint_version`):**
      - Migration `0019_p1_fingerprint_version.py` adds `fingerprint_version INTEGER NOT NULL DEFAULT 1` to `execution.actions`.
      - Identifies pre-existing database records as legacy (version 1) records, while new action submissions persist `fingerprint_version = 2`.
      - Stored fingerprints are never retroactively recalculated, overwritten, or reinterpreted.
    - **Safe Legacy Compatibility & Conflict Handling:**
      - Replaying against legacy (v1) records invokes `_validate_legacy_replay()`: verifies the legacy 5-field fingerprint against dedicated v1 canonicalization, checks `agent_id` match, checks `risk_score` match using exact normalized numeric comparison (0 tolerance; differences < 1e-9 conflict), rejects omission of `invocation_id` or `correlation_id` (because format does not prove provenance; matching explicit values succeed), and validates `expires_in_seconds` against persisted TTL (zero second tolerance; differences of 1s conflict; fails closed if jitter > 0.25s).
      - If exact compatibility cannot safely be established, fails closed with HTTP 409 `IDEMPOTENCY_CONFLICT` requiring a fresh idempotency key rather than falsely accepting divergent requests.
    - **Isolation of Idempotency Key & Transport Metadata:** Excludes the client idempotency key and transport-only headers (IPs, JWT/HMAC tokens, HTTP signatures).
    - **Strict Authorization-Before-Idempotency Ordering:** Authentication, tenant boundary validation, environment-scoped `ACTIONS_PROPOSE` permissions, and initiating agent identity derivation from authenticated principal are strictly enforced BEFORE evaluating database idempotency or computing request fingerprints.
    - **Conflict Rejection (HTTP 409):** Replaying an existing idempotency key with any changed semantic parameter strictly returns HTTP 409 `IDEMPOTENCY_CONFLICT`.

18. **Real Payload Sanitization, Sensitive Data Protection, and Isolated Migration Testing (P1 Remediation 03 — Final Migration Test Isolation & ActionAttempt Versioning):**
    - **Architectural Separation of Execution Payload and Audit Representation:**
      - `execution.actions.sanitized_payload`: stores recursively sanitized payload with `[REDACTED]` replacing sensitive credential values (passwords, tokens, API keys, private keys, client secrets, credentials) and sensitive values (Bearer tokens, Basic auth, PEM/OpenSSH/PGP private keys). Safe for ordinary database queries, audits, and API inspection.
      - `execution.protected_dispatch_payloads`: dedicated table isolating raw execution payloads and expected outcomes under the least-privilege `proofrail_dispatcher` role boundary with Row-Level Security, strictly unreadable by `proofrail_app`.
      - `execution.dispatch_outbox`: payload column permanently removed after migration; outbox retains strictly dispatch metadata.
    - **Deterministic Recursive Sanitizer (`src/proofrail/core/sanitizer.py`):**
      - Recursive traversal over arbitrary nested dictionaries and lists.
      - Case-insensitive key matching handles snake_case, camelCase, kebab-case, and UPPER_CASE (`password`, `PassWord`, `api_key`, `API_KEY`, `client_secret`, `ClientSecret`, `x-api-key`, etc.).
      - Value-level pattern detection redacts Bearer tokens, Basic authorization strings, and PEM/OpenSSH/PGP private keys even under generic key names or inside lists.
      - Non-sensitive execution preservation: preserves counts (`max_tokens`, `token_count`), metrics, and non-sensitive commands without data loss.
      - Input immutability: original input payloads are never mutated in-place.
      - Versioned and deterministic: pure function with `CURRENT_SANITIZER_VERSION = 1`.
    - **ActionAttempt Sanitizer-Version Metadata Tracking (Migration `0021_p1_attempt_sanitizer_ver`):**
      - Added `sanitizer_version INTEGER NOT NULL DEFAULT 1` to `execution.action_attempts`.
      - Backfills all historical attempt rows with version 1.
      - Sets version 1 on new attempt records via `ExecutionService.record_dispatch_outcome()`.
      - Model `ActionAttempt` and schema `ActionAttemptResponse` validate `sanitizer_version = 1`.
    - **Isolated Database Migration Testing Architecture:**
      - Replaced shared test database downgrades with dedicated, dynamically provisioned PostgreSQL databases (`proofrail_iso_mig_<uuid>`).
      - Tests bootstrap schema cleanly, apply migrations to 0019, seed historical unredacted records, verify fail-closed offline migration rejection, execute online upgrade to 0020 and 0021, assert role boundaries and data sanitization, verify fail-closed downgrade, and unconditionally destroy the temporary database in `finally`.
      - Eliminates shared-database pollution and guarantees tests never mask migration regressions.
    - **API Response Minimization & Leak Prevention:**
      - `ActionResponse` in `src/proofrail/execution/schemas.py` includes `sanitized_payload: dict[str, Any]` and strictly excludes raw execution payloads. All action endpoints exclusively return sanitized payload with `[REDACTED]` sentinels.
      - Outbox polling endpoint (`GET /api/v1/executions/outbox/pending`) strictly excludes payload from `DispatchOutboxItemResponse`.
      - Audit records in `evidence.pending_events` store cryptographic digests (`payload_hash`), never raw secrets.
      - Free-form text and log sanitization: `sanitize_text()` scrubs credentials, database connection URLs with passwords, Bearer/Basic headers, and private key blocks from logging and RFC 7807 problem details error responses.



---

## 2. Remediation Details by Finding

### 2.1 Finding 1: Restrict Generic State Transitions

- **Defect:** The generic transition endpoint allowed callers to transition actions into any state, potentially permitting callers to forge outcomes (`SUCCEEDED`, `FAILED`) or bypass authorization (`AUTHORIZED`).
- **Correction:**
  - `POST /api/v1/executions/{action_id}/transitions` now requires `require_permission(Permission.ACTIONS_CANCEL)`.
  - Rejects any request where `target_status != ActionStatus.CANCELLED.value` with `InvalidStateTransitionError` (HTTP 409 Conflict).
  - Validates that the target action is in a cancellable state (`PROPOSED`, `AUTHORIZED`, `QUEUED`). Once an action enters `DISPATCHING`, `DISPATCHED`, or terminal states, caller cancellation is rejected.
  - When cancelled, the corresponding dispatch outbox record is marked `FAILED` with error summary `Action cancelled: {reason}`.
  - Worker transitions remain confined to trusted endpoints:
    - `POST /api/v1/executions/{id}/lease/acquire` -> transitions `AUTHORIZED` or `QUEUED` to `DISPATCHING`.
    - `POST /api/v1/executions/{id}/lease/release` -> transitions `DISPATCHING` to `QUEUED` or `FAILED`.
    - `POST /api/v1/executions/{id}/dispatch/outcome` -> transitions `DISPATCHING` to `SUCCEEDED`, `FAILED`, or `UNKNOWN`.
- **Test Evidence:**
  - `tests/integration/test_generic_state_transitions_restriction.py::test_generic_endpoint_rejects_operational_and_result_states` (PASSED)
  - `tests/integration/test_generic_state_transitions_restriction.py::test_caller_can_cancel_cancellable_states` (PASSED)
  - `tests/integration/test_generic_state_transitions_restriction.py::test_caller_cannot_cancel_active_or_terminal_action` (PASSED)
  - `tests/integration/test_generic_state_transitions_restriction.py::test_caller_without_actions_cancel_is_rejected` (PASSED)

### 2.2 Finding 2: Authoritative Central Dispatch Gate

- **Defect:** Previous gate verification checked only in-memory attributes without locking rows and omitted validation of authorization references, outbox records, and terminal state invariants.
- **Correction:**
  - Implemented fail-closed validation across 12 authoritative conditions with pessimistic row locking (`with_for_update()`):
    1. Action existence in tenant.
    2. Authoritative authorization reference check (`authorization_ref` must be non-empty).
    3. Eligible lifecycle state check (`AUTHORIZED`, `QUEUED`, `DISPATCHING`).
    4. Action expiration check (`expires_at is None or expires_at > now`).
    5. Active lease ownership check (`action.worker_id == worker_id`).
    6. Monotonic fencing token match (`action.last_fencing_token == fencing_token`).
    7. Active lease expiration check (`lease_expires_at is not None and lease_expires_at > now`).
    8. Exactly one corresponding outbox record check (`len(outbox_items) == 1`).
    9. Outbox dispatch eligibility check (`status IN ('PENDING', 'DISPATCHING')`).
    10. Outbox relational key match (`outbox.tenant_id == action.tenant_id` and `outbox.action_id == action.id`).
    11. Outbox fencing token consistency check during active dispatch.
    12. Terminal/quarantine prohibition check on both action and outbox records.
- **Test Evidence:**
  - `tests/integration/test_dispatch_gate_authoritative.py::test_dispatch_gate_all_12_conditions_succeed` (PASSED)
  - `tests/integration/test_dispatch_gate_authoritative.py::test_dispatch_gate_rejects_missing_authorization_ref` (PASSED)
  - `tests/integration/test_dispatch_gate_authoritative.py::test_dispatch_gate_rejects_expired_lease` (PASSED)
  - `tests/integration/test_dispatch_gate_authoritative.py::test_dispatch_gate_rejects_obsolete_fencing_token` (PASSED)
  - `tests/integration/test_dispatch_gate_authoritative.py::test_dispatch_gate_rejects_wrong_worker` (PASSED)
  - `tests/integration/test_dispatch_gate_authoritative.py::test_dispatch_gate_rejects_missing_or_corrupt_outbox` (PASSED)

### 2.3 Finding 3: Authorization Role Policy Alignment

- **Defect:** `ROLE_PERMISSIONS` granted `ACTIONS_AUTHORIZE` to `Role.OPERATOR` and `Role.SECURITY_LEAD`, but M1's PL/pgSQL stored procedure `identity.verify_admin_authorization()` strictly enforces:
  ```sql
  IF v_caller_role = 'admin' ... ELSIF v_caller_role = 'org_admin' ... ELSE RAISE EXCEPTION 'Caller role % is not authorized...';
  ```
- **Correction:**
  - Removed `Permission.ACTIONS_AUTHORIZE` from `Role.OPERATOR` and `Role.SECURITY_LEAD` in `src/proofrail/identity/permissions.py`.
  - `Permission.ACTIONS_AUTHORIZE` is exclusively held by `Role.ADMIN` and `Role.ORG_ADMIN`.
  - Retained `Permission.ACTIONS_AUTHORIZE` in `AGENT_PROHIBITED_PERMISSIONS` to guarantee agents can never authorize execution.
- **Test Evidence:**
  - `tests/integration/test_execution_authorization_security.py::test_agent_principal_cannot_authorize_actions` (PASSED)
  - `tests/integration/test_execution_authorization_security.py::test_authoritative_authorization_succeeds_and_activates_outbox` (PASSED)

### 2.4 Finding 4: Restrict Outbox Access & Minimize Payload

- **Defect:** Outbox polling was accessible with ordinary read permission (`actions:read`), allowing users or auditors to view dispatch queues. The response model also exposed the raw sensitive `payload`.
- **Correction:**
  - `GET /api/v1/executions/outbox/pending` now requires `require_permission(Permission.ACTIONS_DISPATCH)`.
  - Strictly enforces `principal.principal_type == "agent"`; human users, auditors, and non-worker agents fail closed with HTTP 403 Forbidden.
  - Excluded `payload: dict[str, Any]` from `DispatchOutboxItemResponse` in `src/proofrail/execution/schemas.py`. Workers receive only necessary dispatch metadata (`id`, `tenant_id`, `action_id`, `fencing_token`, `status`, `retry_count`, `max_retries`, `next_attempt_after`, `created_at`).
- **Test Evidence:**
  - `tests/integration/test_outbox_access_restriction.py::test_human_admin_cannot_poll_outbox` (PASSED)
  - `tests/integration/test_outbox_access_restriction.py::test_auditor_cannot_poll_outbox` (PASSED)
  - `tests/integration/test_outbox_access_restriction.py::test_unrelated_agent_without_dispatch_permission_cannot_poll_outbox` (PASSED)
  - `tests/integration/test_outbox_access_restriction.py::test_authorized_worker_can_poll_outbox_with_payload_minimization` (PASSED)

### 2.6 Finding 6: Non-Destructive Migration & Historical Attempt Preservation

- **Defect:** Migration `0011_m2_child_integrity.py` contained `DELETE FROM execution.action_attempts WHERE tenant_id IS NULL;`, which silently deleted execution history if attempts existed without tenant IDs.
- **Correction:**
  - Removed all destructive delete statements from the migration chain.
  - Implemented non-destructive backfill: `UPDATE execution.action_attempts a SET tenant_id = act.tenant_id FROM execution.actions act WHERE a.action_id = act.id;`.
  - Added explicit pre-flight orphan detection querying `SELECT count(*) FROM execution.action_attempts WHERE tenant_id IS NULL;`. If any unmatched attempt exists, the migration immediately raises `RuntimeError` and transactional DDL aborts and rolls back completely without data loss.
  - Handled offline SQL generation mode safely when generating static scripts (`conn is None`).
- **Test Evidence:**
  - `tests/integration/test_migration_0011_preservation.py::test_migration_0011_preserves_attempts_and_backfills_tenant_id` (PASSED)
  - `tests/integration/test_migration_0011_preservation.py::test_migration_0011_aborts_on_unmatched_records_and_rolls_back` (PASSED)

### 2.7 Finding 7: Authoritative Authorization Reference Verification & Immutability Ledger

- **Defect:** Central dispatch gate condition 2 only verified that `action.authorization_ref` was a non-empty string, allowing arbitrary or forged strings to satisfy the gate. Additionally, `authorization_ref` lacked database-enforced immutability.
- **Correction:**
  - Replaced non-empty string check with authoritative verification querying `execution.authorization_evidence`.
  - Created durable ledger table `execution.authorization_evidence` tracking `reference`, `tenant_id`, `action_id`, `nonce`, `key_id`, `caller_id`, `operation_digest`, and `authorized_at`.
  - Added foreign key constraint linking `(nonce) REFERENCES identity.consumed_assertion_nonces (nonce)`, guaranteeing that references can only exist if backed by an authoritative consumed M1 assertion.
  - In `ExecutionService.verify_dispatch_eligibility()`, gate validates that the referenced evidence exists, belongs to the correct tenant and action, that the caller remains an active tenant admin, and recalculates the canonical operation digest from current action parameters to detect tampering.
  - Added PostgreSQL BEFORE UPDATE database trigger `trg_protect_action_authorization_ref` on `execution.actions`:
    - Enforces that `authorization_ref` is strictly immutable once assigned.
    - Prevents assignment of `authorization_ref` unless transitioning to `AUTHORIZED` and evidence already exists.
  - Granted only `SELECT, INSERT` to `proofrail_app` on `execution.authorization_evidence`, revoking `UPDATE` and `DELETE`.
- **Test Evidence:**
  - `tests/integration/test_authorization_reference_verification.py::test_valid_verified_authorization_reference_passes_dispatch_gate` (PASSED)
  - `tests/integration/test_authorization_reference_verification.py::test_missing_authorization_reference_rejected_fail_closed` (PASSED)
  - `tests/integration/test_authorization_reference_verification.py::test_forged_authorization_reference_rejected_fail_closed` (PASSED)
  - `tests/integration/test_authorization_reference_verification.py::test_reference_belonging_to_another_action_rejected_fail_closed` (PASSED)
  - `tests/integration/test_authorization_reference_verification.py::test_reference_belonging_to_another_tenant_rejected_fail_closed` (PASSED)
  - `tests/integration/test_authorization_reference_verification.py::test_reference_with_mismatched_operation_digest_rejected_fail_closed` (PASSED)
  - `tests/integration/test_authorization_reference_verification.py::test_reference_whose_authorization_evidence_does_not_exist` (PASSED)
  - `tests/integration/test_authorization_reference_verification.py::test_attempt_to_modify_reference_through_runtime_role_rejected` (PASSED)

- **Defect:** `execution.action_attempts` lacked a `tenant_id` column and composite foreign key, relying on indirect parent subqueries for RLS. Other child tables referencing `execution.actions` (`approval.approval_requests`, `recovery.quarantined_entities`) lacked composite foreign keys.
- **Correction:**
  - Created forward migration `migrations/versions/0011_m2_child_integrity.py`:
    1. Added `tenant_id UUID NOT NULL` to `execution.action_attempts` referencing `identity.tenants (id) ON DELETE RESTRICT`.
    2. Replaced `fk_action_attempts_action_id_actions` with composite `fk_action_attempts_tenant_action` referencing `execution.actions (tenant_id, id) ON DELETE CASCADE`.
    3. Upgraded `execution.action_attempts` RLS policy to direct `tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID` with `FORCE ROW LEVEL SECURITY`.
    4. Replaced `fk_approval_requests_action_id_actions` with composite `fk_approval_requests_tenant_action` referencing `execution.actions (tenant_id, id) ON DELETE CASCADE`.
    5. Replaced `fk_quarantined_entities_action_id_actions` with composite `fk_quarantined_entities_tenant_action` referencing `execution.actions (tenant_id, id) ON DELETE CASCADE`.
  - Updated SQLAlchemy models: `ActionAttempt`, `Action.attempts`, `ApprovalRequest`, `QuarantinedEntity`.
  - Updated `ExecutionService.record_dispatch_outcome()` to populate and query `tenant_id` on attempts.
- **Test Evidence:**
  - `tests/integration/test_tenant_relational_integrity.py::test_dispatch_outbox_composite_fk_rejects_cross_tenant_reference` (PASSED)
  - `tests/integration/test_tenant_relational_integrity.py::test_action_dispatch_gates_composite_fk_rejects_cross_tenant_reference` (PASSED)
  - `tests/integration/test_tenant_relational_integrity.py::test_egress_journal_composite_fk_rejects_cross_tenant_reference` (PASSED)
  - `tests/integration/test_tenant_relational_integrity.py::test_action_attempts_composite_fk_rejects_cross_tenant_reference` (PASSED)
  - `tests/integration/test_tenant_relational_integrity.py::test_approval_requests_composite_fk_rejects_cross_tenant_reference` (PASSED)
  - `tests/integration/test_tenant_relational_integrity.py::test_quarantined_entities_composite_fk_rejects_cross_tenant_reference` (PASSED)

---

### 2.6 Finding 6: Authorization Evidence Trust-Boundary Remediation (Migration 0012)

- **Defect:** `proofrail_app` had direct `INSERT` permissions on `execution.authorization_evidence`, allowing runtime application code to manufacture evidence independently of successful M1 verification. Furthermore, `execution.authorization_evidence (nonce)` had `ON DELETE CASCADE`, which allowed routine nonce cleanup to destroy authorization evidence.
- **Correction:**
  - Forward migration `0012_m2_auth_trust_boundary.py`:
    - Revoked `INSERT, UPDATE, DELETE` on `execution.authorization_evidence` from `proofrail_app` (`GRANT SELECT` only).
    - Replaced `ON DELETE CASCADE` on `nonce` with `ON DELETE RESTRICT` (`fk_auth_evidence_consumed_nonce`).
    - Implemented `execution.record_authorization_evidence(...)` trusted function (`SECURITY DEFINER`, owner `proofrail_migrator`), ensuring that evidence can only be created by authoritative cryptographic assertion verification in `identity.verify_admin_authorization()`.
    - Implemented `execution.purge_expired_consumed_nonces(interval)` procedure owned by `proofrail_migrator`, executable by `proofrail_app`, preserving all nonces referenced by authorization evidence.
    - Strengthened trigger `execution.protect_action_authorization_ref()` to fail closed if transitioning to `AUTHORIZED` with `NULL` `authorization_ref`, and verifying evidence existence on assignment.
- **Test Evidence (`tests/integration/test_authorization_reference_verification.py`):**
  1. `test_01_direct_insert_into_authorization_evidence_rejected` (PASSED — permission denied for proofrail_app)
  2. `test_02_direct_update_of_authorization_evidence_rejected` (PASSED — permission denied for proofrail_app)
  3. `test_03_direct_delete_of_authorization_evidence_rejected` (PASSED — permission denied for proofrail_app)
  4. `test_04_legitimate_m1_assertion_creates_exactly_one_valid_evidence_record` (PASSED — atomic evidence ledger entry created)
  5. `test_05_consumed_nonce_from_another_action_cannot_authorize_target_action` (PASSED — action separation enforced)
  6. `test_06_consumed_nonce_from_another_tenant_cannot_authorize_target_action` (PASSED — cross-tenant assertion rejected)
  7. `test_07_mismatched_caller_cannot_be_recorded_as_authorizer` (PASSED — caller authenticity strictly enforced)
  8. `test_08_mismatched_operation_digest_cannot_be_recorded` (PASSED — digest parity strictly checked)
  9. `test_09_replayed_assertion_cannot_create_another_evidence_record` (PASSED — replay prevention enforced)
  10. `test_10_expired_nonce_cleanup_cannot_delete_authorization_evidence` (PASSED — ON DELETE RESTRICT & retention policy verified)
  11. `test_11_action_authorization_and_evidence_creation_rollback_together` (PASSED — transactional atomicity preserved)
  12. `test_12_dispatch_gate_rejects_any_action_without_valid_trusted_evidence` (PASSED — trigger blocks forged refs; gate rejects unevidenced actions)

---

### 2.7 Finding 7: Nonce Retention Security & Authority Boundary (Migration 0013)

- **Defect:** In migration 0012, `execution.purge_expired_consumed_nonces(interval)` was granted to `proofrail_app` and permitted arbitrary caller-controlled intervals, allowing callers to truncate retention windows or delete unexpired consumed nonces.
- **Correction:**
  - Forward migration `0013_m2_nonce_retention_security.py`:
    - **Authority Restriction:** Explicitly revoked `EXECUTE` on `execution.purge_expired_consumed_nonces(interval)` from `proofrail_app`, `proofrail_auth`, and `PUBLIC`. Cleanup execution is restricted exclusively to `proofrail_migrator` (dedicated maintenance role).
    - **Retention Parameter Bounds:** Validates `p_retention_window` strictly:
      - Negative intervals (`< INTERVAL '0 seconds'`) are rejected with `check_violation`.
      - Zero intervals (`= INTERVAL '0 seconds'`) are rejected with `check_violation` as violating the minimum retention safety buffer.
      - Sub-hour intervals (`< INTERVAL '1 hour'`) are rejected with `check_violation`.
      - Excessively large intervals (`> INTERVAL '365 days'`) are rejected with `check_violation`.
    - **Independent Expiration Enforcement:** Purge deletion independently enforces `can.expires_at < clock_timestamp()` in addition to `can.expires_at < (clock_timestamp() - p_retention_window)`, ensuring that unexpired nonces can never be deleted regardless of caller parameters.
    - **Preservation of Referenced Evidence:** Retains `AND NOT EXISTS (SELECT 1 FROM execution.authorization_evidence ae WHERE ae.nonce = can.nonce)` to guarantee evidence nonces remain indefinitely preserved.
    - **Independent Application Boundary:** Verified that `execution.record_authorization_evidence(...)` remains executable by `proofrail_app` and `proofrail_migrator` with `PUBLIC` execution revoked.
- **Test Evidence (`tests/integration/test_nonce_retention_security.py`):**
  1. `test_01_purge_function_denied_for_application_role` (PASSED — permission denied for proofrail_app)
  2. `test_02_purge_function_denied_for_public` (PASSED — zero PUBLIC grants in routine privileges)
  3. `test_03_maintenance_role_can_execute_purge_function` (PASSED — proofrail_migrator executes successfully)
  4. `test_04_negative_intervals_rejected` (PASSED — check_violation on negative intervals)
  5. `test_05_zero_and_excessively_large_intervals_follow_policy` (PASSED — zero, < 1 hr, and > 365 days rejected)
  6. `test_06_unexpired_consumed_nonces_cannot_be_deleted` (PASSED — future nonces preserved)
  7. `test_07_expired_nonces_referenced_by_authorization_evidence_preserved` (PASSED — evidence-referenced nonces preserved)
  8. `test_08_eligible_expired_unreferenced_nonces_can_be_purged` (PASSED — unreferenced expired nonces safely cleaned up)
  9. `test_09_previously_consumed_valid_assertion_cannot_become_replayable` (PASSED — replay prevention preserved across cleanups)
  10. `test_10_concurrent_cleanup_and_authorization_no_replay_window` (PASSED — concurrent execution has no race conditions or replay window)

### 2.8 Finding 8: Fail-Closed Security Downgrade & Comprehensive Downgrade Review (Migration 0014)

- **Defect:** Migration `0013`'s previous `downgrade()` restored the vulnerable migration 0012 purge implementation and re-granted `EXECUTE` back to `proofrail_app`. Similarly, `0012`'s previous `downgrade()` re-granted `INSERT` on `execution.authorization_evidence` to `proofrail_app` and restored `ON DELETE CASCADE`.
- **Correction:**
  - Forward migration `0014_m2_fail_closed_downgrade.py`:
    - **Fail-Closed Upgrade:** Re-verifies and enforces that all security invariants on `execution.purge_expired_consumed_nonces(interval)` and `execution.authorization_evidence` are locked down.
    - **Fail-Closed Downgrade:** Guarantees that under rollback/downgrade:
      - `EXECUTE` on `execution.purge_expired_consumed_nonces(interval)` is NEVER restored to `proofrail_app`, `proofrail_auth`, or `PUBLIC` (restricted strictly to `proofrail_migrator`).
      - Unbounded purge implementation is NEVER restored.
      - Parameter bounds `[1 hour, 365 days]` and rejection of negative/zero intervals are strictly preserved.
      - Independent `can.expires_at < clock_timestamp()` deletion condition is strictly preserved.
      - Preservation of nonces referenced by `execution.authorization_evidence` is strictly preserved.
      - `proofrail_app` retains `SELECT` only on `execution.authorization_evidence`; `INSERT, UPDATE, DELETE` are never granted during rollback.
      - Foreign key `fk_auth_evidence_consumed_nonce` strictly remains `ON DELETE RESTRICT` (never reverts to `CASCADE`).
  - Audited all M2 migration downgrades (`0009`, `0010`, `0011`, `0012`, `0013`, `0014`) ensuring no privilege escalation or cascading deletions occur on rollback.
- **Test Evidence (`tests/integration/test_migration_downgrade_security.py`):**
  1. `test_head_migration_enforces_fail_closed_acls_and_definition` (PASSED — head migration enforces zero execute on purge for app/auth/public, full parameter bounds and clock checks in function definition, SELECT only for app on evidence, and RESTRICT delete rule)
  2. `test_downgrade_to_0013_preserves_fail_closed_security` (PASSED — downgrade to 0013 preserves zero execute on purge, preserves parameter bounds and clock checks, and preserves SELECT only on evidence)
  3. `test_downgrade_to_0012_preserves_fail_closed_security` (PASSED — downgrade to 0012 preserves zero execute on purge, preserves parameter bounds and clock checks, preserves SELECT only on evidence, and preserves RESTRICT foreign key)
  4. `test_app_role_cannot_execute_purge_or_insert_evidence` (PASSED — runtime proofrail_app connection is denied purge execution and direct evidence insertion with permission denied)

### 2.9 Finding 9: Protect Authorization Evidence from Cascading Deletion (Migration 0015)

- **Defect:** `execution.authorization_evidence(tenant_id, action_id)` originally referenced `execution.actions(tenant_id, id)` with `ON DELETE CASCADE`. If an action was deleted, its authoritative cryptographic evidence would be silently deleted by the database. In addition, the SQLAlchemy model `Action.authorization_evidence` had `cascade="all, delete-orphan"`, enabling application-level cascading deletion.
- **Correction:**
  - Forward migration `0015_m2_protect_auth_evidence.py`:
    - Replaced `ON DELETE CASCADE` on `fk_auth_evidence_tenant_action` with `ON DELETE RESTRICT`.
    - Enforced `ON DELETE RESTRICT` on `fk_auth_evidence_consumed_nonce` (`authorization_evidence.nonce` -> `identity.consumed_assertion_nonces.nonce`).
    - Enforced strict table permissions: `proofrail_app` has `SELECT` only; `DELETE`, `TRUNCATE`, `INSERT`, `UPDATE` are strictly revoked.
    - Implemented fail-closed downgrade ensuring rollback maintains `ON DELETE RESTRICT` and never restores `ON DELETE CASCADE`.
  - SQLAlchemy model updates in `src/proofrail/infrastructure/database/models/execution.py`:
    - Removed `cascade="all, delete-orphan"` from `Action.authorization_evidence`.
    - Updated `AuthorizationEvidence.__table_args__` foreign key constraints to `ondelete="RESTRICT"` for both `fk_auth_evidence_tenant_action` and `fk_auth_evidence_consumed_nonce`.
- **Test Evidence (`tests/integration/test_authorization_evidence_cascade_protection.py`):**
  1. `test_01_deleting_action_referenced_by_authorization_evidence_rejected` (PASSED — deleting referenced action rejected with foreign key violation)
  2. `test_02_deleting_consumed_nonce_referenced_by_authorization_evidence_rejected` (PASSED — deleting referenced consumed nonce rejected with foreign key violation)
  3. `test_03_app_role_cannot_delete_authorization_evidence` (PASSED — DELETE by proofrail_app rejected with permission denied)
  4. `test_04_app_role_cannot_truncate_authorization_evidence` (PASSED — TRUNCATE by proofrail_app rejected with permission denied)
  5. `test_05_authorization_evidence_readable_under_correct_tenant_context` (PASSED — evidence readable under owner tenant; masked under foreign tenant by RLS)
  6. `test_06_nonce_retention_cleanup_works_for_unreferenced_preserves_referenced` (PASSED — unreferenced expired nonces safely purged while referenced nonces are preserved)
  7. `test_07_migration_upgrade_preserves_existing_evidence_records` (PASSED — isolated PostgreSQL test running actual migration chain from base through 0014, asserting pre-0015 CASCADE on action and RESTRICT on nonce, creating action & valid evidence under genuine 0014 schema, upgrading to 0015, asserting post-0015 RESTRICT on both foreign keys, asserting exact evidence preservation, verifying action and nonce deletion rejection, verifying app role DELETE and TRUNCATE denial, and safely dropping the temporary database)
  8. `test_08_downgrade_does_not_reintroduce_unsafe_deletion_behavior` (PASSED — downgrade fails closed, maintaining RESTRICT foreign keys and least-privilege table permissions)
  9. `test_09_app_role_cannot_insert_authorization_evidence` (PASSED — direct INSERT on authorization_evidence by proofrail_app is rejected with permission denied)
  10. `test_10_app_role_cannot_update_authorization_evidence` (PASSED — direct UPDATE on authorization_evidence by proofrail_app is rejected with permission denied)
  11. `test_11_trusted_function_records_authorization_evidence_for_app_role` (PASSED — trusted database function execution.record_authorization_evidence succeeds when executed by proofrail_app, and subsequent transition to AUTHORIZED succeeds)

### 2.10 Finding 10: Restrict Worker Lease Release to QUEUED (P0 Security Remediation 02)

- **Defect:** `release_worker_lease` previously accepted an arbitrary `target_status` from the caller. A compromised or misbehaving worker agent could invoke `POST /api/v1/executions/{action_id}/lease/release` with terminal states such as `SUCCEEDED`, `FAILED`, `UNKNOWN`, `CANCELLED`, or `EXPIRED`, thereby reporting execution outcomes without going through the authoritative dispatch outcome verification gate (`POST /api/v1/executions/{action_id}/dispatch/outcome`).
- **Correction:**
  - **Schema Restructure (`src/proofrail/execution/schemas.py`):**
    - Updated `LeaseReleaseRequest`: pinned `target_status` to `"QUEUED"` (`target_status: str = Field(default="QUEUED", description="Target status after release (strictly QUEUED)")`).
  - **API Route Boundary Enforcement (`src/proofrail/api/routes/execution.py`):**
    - In `release_lease`, added strict pre-condition check:
      ```python
      if request.target_status != ActionStatus.QUEUED.value:
          raise InvalidStateTransitionError(
              f"Lease release may only surrender lease to {ActionStatus.QUEUED.value}; "
              f"received {request.target_status}. Execution outcomes must be reported "
              f"via the dedicated outcome reporting endpoint."
          )
      ```
    - Preserved worker authentication check requiring `principal.principal_type == "agent"`.
  - **Execution Service Hardening (`src/proofrail/execution/service.py`):**
    - In `release_worker_lease`, enforced identical pre-condition before mutating any state or outbox record:
      ```python
      if target_status != ActionStatus.QUEUED.value:
          raise InvalidStateTransitionError(
              f"Lease release may only surrender lease to {ActionStatus.QUEUED.value}; "
              f"received {target_status}. Execution outcomes must be reported "
              f"via the dedicated outcome reporting endpoint."
          )
      ```
    - Enforced lease ownership check: `action.worker_id == worker_id`.
    - Enforced current fencing token match: `action.last_fencing_token == fencing_token`.
    - Enforced valid state transition: `DISPATCHING -> QUEUED`.
    - Cleared worker ownership: `action.worker_id = None`, `action.lease_expires_at = None`.
    - Set action status: `action.status = ActionStatus.QUEUED.value`.
    - Incremented concurrency version: `action.version = action.version + 1`.
    - Set updated timestamp: `action.updated_at = now`.
    - Locked associated outbox row with `with_for_update()` and atomically reset its status: `outbox.status = OutboxStatus.PENDING.value`, `outbox.updated_at = now`.
    - Atomic flush commits the transaction.
- **Test Evidence (`tests/integration/test_worker_lease_release_security.py`):**
  1. `test_01_valid_lease_release_transitions_action_to_queued` (PASSED — valid lease release transitions action status to QUEUED and increments version)
  2. `test_02_valid_lease_release_clears_worker_id_and_lease_expiry` (PASSED — valid release clears worker_id to None and lease_expires_at to None)
  3. `test_03_valid_lease_release_resets_outbox_to_pending` (PASSED — valid release returns outbox status from DISPATCHING to PENDING)
  4. `test_04_lease_release_to_succeeded_rejected` (PASSED — release attempt with target_status='SUCCEEDED' rejected with HTTP 409 INVALID_STATE_TRANSITION)
  5. `test_05_lease_release_to_failed_rejected` (PASSED — release attempt with target_status='FAILED' rejected with HTTP 409 INVALID_STATE_TRANSITION)
  6. `test_06_lease_release_to_unknown_rejected` (PASSED — release attempt with target_status='UNKNOWN' rejected with HTTP 409 INVALID_STATE_TRANSITION)
  7. `test_07_lease_release_to_cancelled_rejected` (PASSED — release attempt with target_status='CANCELLED' rejected with HTTP 409 INVALID_STATE_TRANSITION)
  8. `test_08_lease_release_to_expired_rejected` (PASSED — release attempt with target_status='EXPIRED' rejected with HTTP 409 INVALID_STATE_TRANSITION)
  9. `test_09_rejected_release_leaves_action_and_outbox_unchanged` (PASSED — rejected release leaves action DISPATCHING, worker_id, lease expiry, and outbox DISPATCHING strictly intact)
  10. `test_10_lease_release_with_stale_fencing_token_rejected` (PASSED — lease release with stale fencing token rejected with FencingTokenError)
  11. `test_11_worker_cannot_release_another_workers_lease` (PASSED — worker attempting to release another worker's lease rejected with LeaseOwnershipError)
  12. `test_12_normal_dispatch_outcome_continues_working_via_dedicated_endpoint` (PASSED — normal execution outcome reporting continues working authoritatively via dedicated /dispatch/outcome endpoint)

### 2.11 Finding 11: Authenticated Agent & Environment Authorization at Submission (P0 Security Remediation 03)

- **Defect:** The action submission endpoint (`POST /api/v1/executions`) previously accepted `agent_id` and `environment_id` directly from the request body while discarding the authenticated principal. This created severe trust-boundary vulnerabilities:
  - An authenticated agent could impersonate any other agent identity by simply supplying a different `agent_id`.
  - An agent could propose actions into environments it had no authorization to access.
  - An agent could reference cross-tenant environments or cross-tenant agent identities.
  - Idempotent replay checks were evaluated before authorization, allowing unauthorized callers to probe or access existing actions.
- **Correction:**
  - **Schema Restructure (`src/proofrail/execution/schemas.py`):**
    - Updated `ActionCreateRequest`: `agent_id: UUID | None = Field(default=None, ...)`. Allows agent principals to omit `agent_id` (derived automatically from credentials) while requiring it for human operators.
  - **Environment-Scoped Dependency (`src/proofrail/api/dependencies.py`):**
    - Updated `require_permission(permission, target_environment_id=None)`: added support for environment scoping via explicit parameter or `X-Environment-ID` header.
  - **Route Trust Boundary (`src/proofrail/api/routes/execution.py`):**
    - In `submit_action`, enforced route-level `check_permission(principal, Permission.ACTIONS_PROPOSE, target_tenant_id=tenant_id, target_environment_id=request.environment_id)`.
    - Passed authenticated `principal` to `service.submit_action(tenant_id, request, principal=principal)`.
  - **Service-Layer Dual Protection (`src/proofrail/execution/service.py`):**
    - In `submit_action`:
      - Validated principal presence and tenant membership (`principal.is_authorized_for_tenant(tenant_id)`).
      - Enforced environment-scoped permission check (`check_permission`).
      - Validated `Environment` in database: must exist and `environment.tenant_id == tenant_id`.
      - For Agent principals:
        - Verified `initiating_agent_id = UUID(principal.principal_id)`.
        - Enforced anti-impersonation: if `request.agent_id is not None and request.agent_id != initiating_agent_id`, raises `AuthorizationError`.
        - Enforced fail-closed unscoped agent authorization: if both `principal.environment_id` and `agent.environment_id` are NULL, raises `AuthorizationError` (HTTP 403 `ACCESS_DENIED`).
        - Enforced conflicting scope rejection: if `principal.environment_id` and `agent.environment_id` are both set and differ, raises `AuthorizationError` (HTTP 403 `ACCESS_DENIED`).
        - Enforced environment scope on principal: if `principal.environment_id is not None`, must equal `request.environment_id`.
        - Validated `Agent` in database: must exist, be active (`is_active is True`), belong to tenant (`agent.tenant_id == tenant_id`), and if `agent.environment_id is not None`, must equal `request.environment_id`.
      - For Human principals:
        - Enforced `agent_id` is provided in request body.
        - Validated selected `Agent` in database: must exist, be active, belong to tenant, and match environment if scoped.
      - Enforced all authorization checks strictly BEFORE idempotency lookup or database persistence.
      - Enforced replay agent matching: an agent cannot replay an action created by a different agent.
- **Test Evidence (`tests/integration/test_submission_authorization_security.py`):**
  1. `test_01_agent_submits_action_using_own_authorized_identity_and_environment` (PASSED — agent successfully submits with explicit or derived agent_id)
  2. `test_02_agent_cannot_submit_action_using_another_agents_identity` (PASSED — agent impersonation rejected with HTTP 403 ACCESS_DENIED)
  3. `test_03_agent_cannot_submit_into_unauthorized_environment` (PASSED — agent submitting to unassigned environment rejected with HTTP 403 ACCESS_DENIED)
  4. `test_04_agent_cannot_submit_into_another_tenants_environment` (PASSED — cross-tenant environment submission rejected with HTTP 403)
  5. `test_05_agent_cannot_submit_using_another_tenants_agent_identity` (PASSED — cross-tenant agent identity rejected with HTTP 403 for both agent and human)
  6. `test_06_human_with_permission_can_submit_legitimate_action` (PASSED — human operator holding actions:propose submits legitimate action)
  7. `test_07_human_without_permission_is_rejected` (PASSED — human auditor lacking actions:propose rejected with HTTP 403 ACCESS_DENIED)
  8. `test_08_failed_authorization_creates_no_action_outbox_or_audit_record` (PASSED — failed submission creates zero action, outbox, or audit rows)
  9. `test_09_idempotent_replay_cannot_bypass_authorization_checks` (PASSED — unauthorized callers cannot replay or acquire existing actions)
  10. `test_10_existing_valid_submission_and_idempotency_remains_functional` (PASSED — fresh 201, replay 200, and conflict 409 function as expected)
  11. `test_11_agent_and_api_key_scoped_to_requested_environment_accepted` (PASSED — Scenario 1: agent and API key scoped to requested environment -> 201 Created)
  12. `test_12_api_key_scoped_registered_agent_unscoped_accepted` (PASSED — Scenario 2: API key scoped to requested environment, registered agent unscoped -> 201 Created)
  13. `test_13_registered_agent_scoped_api_key_unscoped_accepted` (PASSED — Scenario 3: registered agent scoped to requested environment, API key unscoped -> 201 Created)
  14. `test_14_both_agent_and_api_key_unscoped_rejected` (PASSED — Scenario 4: both agent and API key unscoped -> rejected with HTTP 403 ACCESS_DENIED)
  15. `test_15_conflicting_agent_and_api_key_scopes_rejected` (PASSED — Scenario 5: conflicting agent and API key scopes -> rejected with HTTP 403 ACCESS_DENIED)
  16. `test_16_unscoped_agent_rejection_creates_no_records` (PASSED — Scenario 6: unscoped agent rejection creates zero action, outbox, or audit records)

### 2.12 Finding 12: Fail-Closed JWT Revocation Enforcement (P0-04)

- **Defect:** In `src/proofrail/identity/service.py`, `authenticate_human_token()` previously caught any exception during Redis blacklist lookup (`except Exception as err: logger.warning(...)`) and silently continued authentication. If Redis was unavailable, down, or timed out, revoked tokens were accepted. Furthermore, if a token lacked a `jti` claim, revocation checking was bypassed entirely. Additionally, truthiness evaluation (`if is_revoked:`) allowed empty byte strings (`b""`) to bypass revocation.
- **Correction:**
  - **Fail-Closed Revocation Enforcement (`src/proofrail/identity/service.py`):**
    - Enforced mandatory non-empty string `jti` claim validation; tokens with missing, empty, or whitespace JTIs are rejected with `AuthenticationError` (HTTP 401).
    - Enforced strict non-None existence check: `if is_revoked is not None:` rejects any existing blacklist entry in Redis, including `b""`, `""`, and `b"revoked"` with `AuthenticationError("Session token has been revoked")` (HTTP 401).
    - Introduced `AuthenticationServiceUnavailableError` (subclass of `RedisConnectionError`, HTTP 503 `AUTHENTICATION_SERVICE_UNAVAILABLE`). Missing `redis_client` or any Redis exception (`ConnectionError`, `TimeoutError`, `ResponseError`, unexpected errors) raises `AuthenticationServiceUnavailableError`, returning HTTP 503 instead of 401, clearly distinguishing infrastructure outages from invalid credentials.
    - Internal Redis connection strings, addresses, and secrets are excluded from client error details.
  - **Dependency Integrity (`src/proofrail/api/dependencies.py`):**
    - Verified that exceptions from `authenticate_human_token()` propagate directly through `require_authenticated_principal` without catching or falling back to `dev-fallback-user`.
- **Test Evidence (`tests/integration/test_jwt_revocation_enforcement.py`):**
  1. `test_01_redis_returns_none_valid_token_accepted` (PASSED — when Redis returns None, valid token authenticates normally via direct call and HTTP 200)
  2. `test_02_redis_returns_b_revoked_rejected_with_401` (PASSED — revoked token blacklisted in Redis is rejected with HTTP 401 AUTHENTICATION_FAILED)
  3. `test_03_redis_returns_b_empty_rejected_with_401` (PASSED — Redis returning b"" is rejected with HTTP 401, validating non-None existence semantics)
  4. `test_04_redis_connection_failure_rejected_with_503` (PASSED — Redis connection failure produces HTTP 503 without leaking internal endpoints)
  5. `test_05_redis_timeout_rejected_with_503` (PASSED — Redis socket read timeout produces HTTP 503)
  6. `test_06_redis_command_error_rejected_with_503` (PASSED — Redis command/protocol error produces HTTP 503)
  7. `test_07_unexpected_redis_lookup_exception_rejected_with_503` (PASSED — unexpected exception produces HTTP 503)
  8. `test_08_invalid_signature_expired_and_missing_jti_remain_401` (PASSED — invalid signature, expired token, and missing/empty JTI remain strictly HTTP 401)
  9. `test_09_redis_outage_never_activates_development_fallback` (PASSED — Redis outage strictly produces 503 and avoids fallback principal)
  10. `test_10_existing_human_login_and_agent_api_key_flows_continue_working` (PASSED — human login and agent API-key execution flows remain fully operational)
  11. `test_11_none_redis_client_fails_closed_with_503` (PASSED — passing None redis_client to authenticate_human_token strictly produces 503)

### 2.13 Finding 13: Expired DISPATCHING Lease Recovery & Ambiguous Dispatch Quarantine (P0-05)

- **Defect:** Actions with expired worker leases could remain stranded indefinitely in `DISPATCHING`. If an expired lease was simply allowed to be re-acquired or returned to `QUEUED`, a potentially executed action could be dispatched again, causing duplicate external execution.
- **Correction:**
  - **Durable Recovery Method (`src/proofrail/execution/service.py`):**
    - `recover_expired_leases(tenant_id, action_id, batch_size)` queries `execution.actions` where `status = 'DISPATCHING'` and `lease_expires_at <= clock_timestamp()`, using `FOR UPDATE SKIP LOCKED`.
    - Locks corresponding `execution.dispatch_outbox` record with `FOR UPDATE`.
    - Quarantines action to `UNKNOWN` and outbox record to `AMBIGUOUS` (never automatically to `QUEUED` or `PENDING`).
    - Clears `worker_id = None` and `lease_expires_at = None`, increments `version = version + 1`, while strictly preserving `last_fencing_token` (never decremented, reseeded, or reset).
    - Populates `error_summary` and structured `failure_metadata` (`recovery_reason = "LEASE_EXPIRED_DISPATCHING"`).
    - Emits a durable `PendingEvent` with `event_type = "LEASE_EXPIRED_RECOVERED"`.
    - Guarantees strict idempotency: repeated recovery on the same action is safe and non-duplicative.

### 2.14 Finding 14: P0-05 Durable Database Discovery, Dedicated Authorization & Atomic Rollback Remediation

- **Defect & Blocking Issues:**
  1. The initial background recovery relied on process-local `_active_tenants` set and best-effort Redis registration, failing after application restart, Redis outage, or across multiple application instances.
  2. The recovery endpoints used `ACTIONS_READ`, allowing read-only auditors to trigger recovery and lacking explicit operator mutation authorization.
  3. No integration tests proved atomic rollback across Action, DispatchOutbox, and PendingEvent records on transaction failure.
  4. Discovery starvation: Bounded discovery without deterministic ordering or persistent pagination allowed failing earlier tenants to repeatedly occupy the discovery batch, permanently starving later tenants.
  5. Cross-tenant discovery privilege boundary violation: Migration 0016 granted `EXECUTE ON FUNCTION execution.discover_expired_lease_tenants(integer) TO proofrail_app`, allowing the ordinary application role to enumerate cross-tenant identifiers without tenant context.
- **Correction:**
  - **Durable Database-Backed Tenant Discovery with Persistent Round-Robin Cursor (Migration `0016_m2_lease_recovery_discovery.py`):**
    - Removed process-local `_active_tenants` in-memory set and Redis `sadd/smembers` registration from `src/proofrail/execution/recovery.py` and `service.py`.
    - Added `cursor_tenant_id UUID NULL` column to `execution.fencing_coordination` table and seeded a persistent coordination row `'lease_recovery_cursor'` with `current_token = 0`.
    - Implemented `execution.discover_expired_lease_tenants(p_limit integer DEFAULT 100)`: a PostgreSQL `SECURITY DEFINER` function owned by `proofrail_migrator` with search path `execution, public, pg_temp`.
    - Coordinates concurrent instances via pessimistic row-level locking (`SELECT ... FOR UPDATE` on `execution.fencing_coordination`).
    - Implemented fair round-robin cursor pagination: queries `a.tenant_id > v_last_cursor` ordered by `a.tenant_id ASC LIMIT p_limit`. If fewer than `p_limit` tenants are found and the previous cursor was non-null, wraps around to query `a.tenant_id <= v_last_cursor` up to the remaining limit.
    - Durable cursor advancement: updates `cursor_tenant_id` and increments `current_token` in the database within the discovery transaction. Rollback on failure cleanly reverts cursor state.
    - Survives application restarts: cursor state resides durably in PostgreSQL and is restored immediately on boot without requiring memory caches or Redis.
    - Added scoped RLS policy `migrator_select_actions` on `execution.actions` (`FOR SELECT TO proofrail_migrator USING (true)`). Preserves forced RLS and tenant isolation on `proofrail_app` without ordinary role bypass.
    - Discovery failures are raised and logged visibly at `ERROR` level, preventing silent empty sweeps.
  - **Privilege Separation & Dedicated Recovery Runtime Role (`proofrail_recovery`):**
    - Created dedicated runtime database role `proofrail_recovery` (`LOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOINHERIT`, `NOREPLICATION`, `NOBYPASSRLS`).
    - Strictly revoked `EXECUTE ON FUNCTION execution.discover_expired_lease_tenants(integer)` from `PUBLIC` and `proofrail_app`. The ordinary application role cannot execute discovery or enumerate cross-tenant IDs.
    - Granted `USAGE ON SCHEMA execution` and `EXECUTE ON FUNCTION execution.discover_expired_lease_tenants(integer)` exclusively to `proofrail_recovery`.
    - `proofrail_recovery` has zero direct table privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) on `execution.actions` or any tenant table. Direct queries fail with `permission denied`.
    - `proofrail_recovery` does not have `BYPASSRLS` (`rolbypassrls = False`).
    - Dedicated connection pool: `src/proofrail/infrastructure/database/session.py` provides `get_recovery_session_factory()` bound to `proofrail_recovery`, completely isolated from normal API connections (`proofrail_app`).
    - Tenant-scoped mutations remain strictly under `proofrail_app` with forced RLS and `app.current_tenant_id` session context.
  - **Dedicated Recovery Permission (`src/proofrail/identity/permissions.py`, `src/proofrail/api/routes/execution.py`):**
    - Added dedicated permission `Permission.ACTIONS_RECOVER = "actions:recover"`.
    - Assigned `ACTIONS_RECOVER` to `Role.ADMIN` and `Role.OPERATOR`.
    - Excluded from `Role.AUDITOR` and `Role.ORG_AUDITOR` (auditors receive HTTP 403 Forbidden).
    - Added `ACTIONS_RECOVER` to `AGENT_PROHIBITED_PERMISSIONS` (worker agents receive HTTP 403 Forbidden).
    - Enforced tenant boundary: operators can only recover within their authenticated tenant; cross-tenant attempts fail closed with HTTP 403/404.
  - **Atomic Rollback & State Preservation (`src/proofrail/execution/service.py`):**
    - Real PostgreSQL integration tests verify that transaction errors occurring before commit atomically roll back Action status (remains `DISPATCHING`), Outbox status (remains `DISPATCHING`), and PendingEvent (0 records created).
  - **Test Evidence (`tests/integration/test_expired_lease_recovery.py` — 28 Tests):**
    1. `test_01_durable_database_discovery_finds_expired_tenants` (PASSED — recovery role discovers expired tenants directly)
    2. `test_02_restart_discovery_without_memory_or_redis_caches` (PASSED — fresh engine/worker discovers and recovers expired leases after simulated restart)
    3. `test_03_redis_outage_does_not_impair_discovery_or_recovery` (PASSED — recovery succeeds without Redis during simulated outage)
    4. `test_04_multi_instance_recovery_workers_coordination` (PASSED — concurrent worker instances safely coordinate via SKIP LOCKED)
    5. `test_05_discovery_failure_is_visible_and_raises` (PASSED — database discovery failures visibly raise and are tracked on worker)
    6. `test_06_auditor_denied_recovery_endpoints` (PASSED — Role.AUDITOR receives HTTP 403 on both recovery endpoints)
    7. `test_07_agent_principal_denied_recovery_endpoints` (PASSED — agent principals receive HTTP 403 Forbidden)
    8. `test_08_authorized_operator_in_own_tenant_succeeds` (PASSED — operator in own tenant successfully recovers expired leases)
    9. `test_09_operator_cross_tenant_recovery_forbidden` (PASSED — cross-tenant recovery attempts fail closed)
    10. `test_10_atomic_rollback_on_recovery_transaction_failure` (PASSED — transaction failure rolls back Action, Outbox, and PendingEvent together)
    11. `test_11_exactly_once_recovery_and_quarantine_preservation` (PASSED — idempotent recovery preserves quarantine in UNKNOWN/AMBIGUOUS)
    12. `test_12_non_expired_lease_untouched` (PASSED — active non-expired leases remain completely untouched)
    13. `test_13_stale_worker_rejected_after_recovery` (PASSED — stale workers rejected with HTTP 409 STALE_WORKER on outcome, renewal, and release)
    14. `test_14_quarantined_action_never_polled_by_outbox` (PASSED — quarantined actions in UNKNOWN/AMBIGUOUS excluded from polling)
    15. `test_15_full_lifespan_recovery_worker_integration` (PASSED — background recovery worker manages lifecycle via FastAPI lifespan)
    16. `test_16_round_robin_pagination_prevents_discovery_starvation` (PASSED — proves failing earlier tenants cannot starve later tenants across bounded batches)
    17. `test_17_discovery_cursor_survives_application_restart` (PASSED — proves cursor position persists across complete application engine restart)
    18. `test_18_concurrent_instances_coordinate_cursor_advancement_safely` (PASSED — proves concurrent workers safely coordinate row locking covering exactly the 4 expected tenants with zero overlap)
    19. `test_19_discovery_transaction_failure_rolls_back_cursor` (PASSED — proves discovery transaction rollback reverts cursor atomically)
    20. `test_20_proofrail_app_cannot_execute_discovery_function` (PASSED — proofrail_app is strictly denied execute on discovery function)
    21. `test_21_proofrail_app_cannot_enumerate_tenant_ids_without_tenant_context` (PASSED — proofrail_app cannot enumerate cross-tenant IDs under forced RLS)
    22. `test_22_recovery_role_can_execute_discovery_operation` (PASSED — proofrail_recovery executes discovery successfully)
    23. `test_23_recovery_role_cannot_directly_query_actions_table` (PASSED — proofrail_recovery has zero direct table privileges on actions)
    24. `test_24_recovery_role_does_not_have_bypassrls` (PASSED — proofrail_recovery has rolbypassrls=False and rolsuper=False)
    25. `test_25_public_cannot_execute_discovery_function` (PASSED — PUBLIC and proofrail_app have execute revoked; proofrail_recovery has execute)
    26. `test_26_existing_tenant_scoped_app_operations_work` (PASSED — tenant-scoped action workflows operate normally under proofrail_app)
    27. `test_27_recovery_role_connection_pool_isolated` (PASSED — recovery pool connects as proofrail_recovery; runtime pool connects as proofrail_app)
    28. `test_28_live_recovery_worker_executes_with_recovery_role` (PASSED — live recovery worker discovers under proofrail_recovery and executes mutations under proofrail_app)
    29. `test_29_recovery_connection_reports_session_user_proofrail_recovery` (PASSED — proves PostgreSQL connection authenticates as proofrail_recovery and session_user matches)
    30. `test_30_runtime_connection_reports_session_user_proofrail_app` (PASSED — proves runtime PostgreSQL connection authenticates as proofrail_app and session_user matches)
    31. `test_31_recovery_worker_fails_closed_if_session_user_is_not_proofrail_recovery` (PASSED — proves recovery worker fails closed with RuntimeError before running discovery if connection is not authenticated as proofrail_recovery)

  - **Enforce Separate Recovery Credentials & Dedicated Role Identity (`src/proofrail/core/config.py`, `.env.example`, `docker/postgres/init-db.sql`):**
    - In staging and production, requires `recovery_database_user == "proofrail_recovery"`.
    - Parses `recovery_database_url_override` and strictly requires the username to be `"proofrail_recovery"`, rejecting URLs using `proofrail_app`, `proofrail_migrator`, `proofrail_auth`, or any other role without silently rewriting.
    - Uses robust URL parsing (`urllib.parse.urlsplit` and `unquote`), handling percent-encoded credentials and special characters correctly.
    - Resolves and compares effective credentials across all override URLs and raw password fields:
      - Application: `database_url` if configured, otherwise `database_password`.
      - Migration: `migration_database_url_override` if configured, otherwise `migration_password`.
      - Authentication: `auth_database_url_override` if configured, otherwise effective authentication password.
      - Recovery: `recovery_database_url_override` if configured, otherwise `recovery_database_password`.
    - Strictly rejects recovery credentials matching any effective application, migration, or authentication credential using unquoted comparisons.
    - Rejects missing, empty, known development, or insecure recovery credentials in staging and production.
    - Never falls back to `database_password` for the recovery role outside development and testing.
    - Startup and connection validation: `validate_recovery_connection_role()` queries `SELECT session_user` and fails closed (`RuntimeError`) if the connection does not report `proofrail_recovery`. Validated both on FastAPI lifespan boot and in `run_lease_recovery_sweep()` before calling `discover_expired_lease_tenants()`.
    - Preserves development and testing defaults (`proofrail_recovery_dev_pw`).
    - Never logs database passwords or full credential-bearing URLs.
    - Verified in `tests/unit/test_config.py` with 23 dedicated configuration tests (51 total in file).

---

### 2.16 Finding 16 (P1-01): Unique Worker Instance Identity and Lease Ownership (Final Correction: Fork-Safe Identity, Gate Validation & Missing Expiry Handling)

- **Defect:** Previously, `action.worker_id` stored the authenticated agent's `principal.principal_id`. If multiple worker processes executed under the same agent credentials (API key), they shared lease ownership. Process A could renew, release, or report outcomes on a lease acquired by Process B, creating race conditions, split-brain executions, and undefined fencing semantics. In earlier revisions, shared identity fallbacks (`default-{principal_id}`, deriving instance ID from agent ID, legacy request `worker_id` substitution, environment-variable static overrides) were still permitted, cached process identities were not fork-safe across child processes, direct service calls to `verify_dispatch_eligibility()` did not independently validate identity format before checking worker assignment, legacy active DISPATCHING actions with NULL `worker_instance_id` were not properly failed closed, and an action in DISPATCHING with a NULL `lease_expires_at` could be taken over without satisfying the expiry check or left stranded without recovery discovery.
- **Correction:**
  - **Fork-Safe & Thread-Safe Worker Process Identity Management (`src/proofrail/execution/worker_identity.py`):**
    - Removed all shared fallbacks (`default-{principal_id}`), agent credential derivation, and environment variable static overrides (`PROOFRAIL_WORKER_INSTANCE_ID`).
    - Every worker process generates a cryptographically random, unique worker instance identity once at process boot via `secrets.token_hex(16)` (`generate_instance_id()`).
    - Associated cached instance ID with owner process ID (`_owner_pid = os.getpid()`). On `get_instance_id()`, compares current OS PID with cached owner PID. If mismatched (such as after `os.fork()`), automatically invalidates the inherited cache and generates a fresh identity.
    - Implemented double-checked locking using `threading.Lock` to guarantee thread safety during concurrent first-time access.
    - Registered `os.register_at_fork(after_in_child=...)` on platforms supporting it to reset cached state and reinitialize locks in child processes.
    - The identity remains stable for repeated calls within the same process (`get_instance_id()`) and rotates on process restart (`rotate_instance_id()`).
    - Added strict character and length validation: `1..128` characters matching `^[a-zA-Z0-9_\-\.:]{1,128}$` via `validate_worker_instance_id()`. Invalid or empty identities fail closed with `WorkerInstanceIdentityError` (HTTP 422 Unprocessable Content / Entity, code `INVALID_WORKER_INSTANCE`).
    - Documented architectural client responsibility: worker clients must generate and retain their instance identity for the lifetime of their process and transmit it on every operation.
  - **Database Schema (Migration `0017_p1_worker_instance_identity`):** Added `worker_instance_id VARCHAR(128) NULL` to `execution.actions` and `execution.action_attempts`. Added columns to SQLAlchemy models `Action` and `ActionAttempt`.
  - **Pydantic Schemas (`src/proofrail/execution/schemas.py`):** Added `worker_instance_id` with regex constraint `^[a-zA-Z0-9_\-\.:]{1,128}$`, `min_length=1`, and `max_length=128` to `LeaseAcquireRequest`, `LeaseRenewRequest`, `LeaseReleaseRequest`, `DispatchOutcomeRequest`, and `ActionResponse`.
  - **Route-Layer Fail-Closed Enforcement (`src/proofrail/api/routes/execution.py`):**
    - Updated `_resolve_worker_instance_id()`: removed `principal_id` and legacy `payload_worker_id` arguments.
    - Explicitly resolves candidate from `X-Worker-Instance-ID` header or `worker_instance_id` payload/query parameter.
    - Required on all 5 lease endpoints (`POST /lease/acquire`, `POST /lease/renew`, `POST /lease/release`, `GET /dispatch/gate`, `POST /dispatch/outcome`). Missing, empty, or whitespace identities fail closed immediately with HTTP 422 `INVALID_WORKER_INSTANCE`.
  - **Fail Closed for Legacy NULL-Instance Leases & Service-Layer Isolation (`src/proofrail/execution/service.py`):**
    - Independently validates `worker_instance_id` at the service layer in `acquire_worker_lease()`, `renew_worker_lease()`, `release_worker_lease()`, `verify_dispatch_eligibility()`, and `record_dispatch_outcome()`.
    - `acquire_worker_lease()`: If action is active `DISPATCHING` (`lease_expires_at > now`) and has `worker_instance_id IS NULL`, rejects with `LeaseConflictError` (HTTP 409). Never silently reassigns legacy leases. If expired (`lease_expires_at <= now`), allows safe takeover, advancing monotonic fencing token and logging `LEASE_EXPIRED_TAKEOVER` in `evidence.pending_events`.
    - `renew_worker_lease()`: If `action.worker_instance_id IS NULL` or does not match `resolved_instance_id`, raises `StaleWorkerError` (HTTP 409).
    - `release_worker_lease()`: If `action.worker_instance_id IS NULL` or does not match `resolved_instance_id`, raises `StaleWorkerError` (HTTP 409).
    - `verify_dispatch_eligibility()` (Condition 5): Validates `validate_worker_instance_id(worker_instance_id)` at the very beginning of Condition 5. If `worker_instance_id` is missing/empty/malformed/oversized, catches `WorkerInstanceIdentityError` and returns `(False, "Invalid worker instance identity: ...")`. If `action.worker_instance_id IS NULL`, returns `(False, "Action lease has unassigned (NULL) worker instance identity; cannot pass dispatch gate")`. If mismatched, returns ineligible.
    - `record_dispatch_outcome()`: If `action.worker_instance_id IS NULL` or does not match `resolved_instance_id`, raises `StaleWorkerError` (HTTP 409).
    - `recover_expired_leases()`: Clears `worker_instance_id = None` and records previous instance identity in failure metadata.
  - **Fail-Closed Handling of Missing Lease Expiry & Discovery (Migration `0018_p1_missing_expiry_recovery`):**
    - Added `InconsistentLeaseStateError(ProofrailError)` (`code="INCONSISTENT_LEASE_STATE"`, `status_code=409`).
    - In `acquire_worker_lease()`: when `action.status == DISPATCHING`:
      - If `lease_expires_at > now`: preserves active-lease ownership checks.
      - If `lease_expires_at is not None` and `<= now`: permits explicit expired-lease takeover with monotonically incremented fencing token.
      - If `lease_expires_at is None`: rejects acquisition with `InconsistentLeaseStateError` (HTTP 409). Does not issue a new fencing token or overwrite worker ownership; does not treat missing expiry as expired lease.
    - In `renew_worker_lease()` and `record_dispatch_outcome()`: rejects `lease_expires_at is None` with `StaleWorkerError` (HTTP 409).
    - Forward migration `0018_p1_missing_expiry_recovery.py` replaces `execution.discover_expired_lease_tenants(p_limit)` with `WHERE a.status = 'DISPATCHING' AND (a.lease_expires_at IS NULL OR a.lease_expires_at <= clock_timestamp())`. Retains `SECURITY DEFINER`, ownership by `proofrail_migrator`, exclusive execute permission to `proofrail_recovery`, and fail-closed downgrade.
    - In `recover_expired_leases()`: queries `or_(Action.lease_expires_at.is_(None), Action.lease_expires_at <= func.clock_timestamp())`, quarantining missing-expiry DISPATCHING actions to `UNKNOWN` and outbox to `AMBIGUOUS`, clearing worker ownership and lease expiry, preserving fencing tokens, recording `failure_metadata["recovery_reason"] = "MISSING_LEASE_EXPIRY_DISPATCHING"` when previous expiry was NULL, and emitting durable audit events to `evidence.pending_events`.
- **Test Evidence (`tests/integration/test_worker_instance_identity.py` — 31 Tests + `test_expired_lease_recovery.py` Test 32):**
  1. `test_01_missing_worker_instance_id_rejected_on_acquisition` (PASSED — Scenario 1: missing, empty, invalid chars, and oversized IDs rejected with HTTP 422)
  2. `test_02_missing_id_rejected_on_renewal` (PASSED — Scenario 2: missing and empty ID rejected on renewal with HTTP 422)
  3. `test_03_missing_id_rejected_on_release` (PASSED — Scenario 3: missing ID rejected on release with HTTP 422)
  4. `test_04_missing_id_cannot_pass_dispatch_gate` (PASSED — Scenario 4: missing ID rejected on gate route with HTTP 422 and service returns eligible: False)
  5. `test_05_missing_id_rejected_on_outcome_reporting` (PASSED — Scenario 5: missing ID rejected on outcome with HTTP 422)
  6. `test_06_fork_children_receive_unique_identities` (SKIPPED on Windows due to platform absence of fork start method; supported and validated on POSIX)
  7. `test_07_parent_and_spawned_child_receive_different_identities` (PASSED — Scenario 7: parent and spawned child process receive distinct instance identities via multiprocessing)
  8. `test_08_repeated_get_instance_id_calls_within_one_process_return_same_identity` (PASSED — Scenario 8: repeated calls within the same process remain stable)
  9. `test_09_simulated_restart_produces_different_identity` (PASSED — Scenario 9: process restart rotates ID and restarted process cannot renew old active lease)
  10. `test_10_multiple_processes_with_identical_env_receive_unique_identities` (PASSED — Scenario 10: multiple processes sharing identical environment configurations receive distinct identities)
  11. `test_11_concurrent_first_time_identity_generation` (PASSED — Scenario 11: concurrent threads accessing get_instance_id() for the first time receive the same stable process identity)
  12. `test_12_direct_service_verify_dispatch_eligibility_rejects_malformed_identity` (PASSED — Scenario 12: direct service call to verify_dispatch_eligibility() rejects malformed identity)
  13. `test_13_direct_service_verify_dispatch_eligibility_rejects_oversized_identity` (PASSED — Scenario 13: direct service call rejects oversized identity > 128 chars)
  14. `test_14_direct_service_verify_dispatch_eligibility_rejects_whitespace_identity` (PASSED — Scenario 14: direct service call rejects whitespace-only identity)
  15. `test_15_same_agent_different_instance_ids_cannot_share_active_lease` (PASSED — Scenario 15: same agent credentials with different instance IDs rejected with 409 LEASE_CONFLICT)
  16. `test_16_legacy_active_null_instance_lease_cannot_be_renewed` (PASSED — Scenario 16: legacy active lease with NULL instance identity rejected on renewal with 409 STALE_WORKER)
  17. `test_17_legacy_active_null_instance_lease_cannot_be_released` (PASSED — Scenario 17: legacy active lease with NULL instance identity rejected on release with 409 STALE_WORKER)
  18. `test_18_legacy_active_null_instance_lease_cannot_pass_dispatch_gate` (PASSED — Scenario 18: legacy active lease with NULL instance identity cannot pass dispatch gate with eligible: False)
  19. `test_19_legacy_active_null_instance_lease_cannot_report_outcome` (PASSED — Scenario 19: legacy active lease with NULL instance identity rejected on outcome with 409 STALE_WORKER)
  20. `test_20_expired_legacy_lease_takeover_advances_fencing_token` (PASSED — Scenario 20: expired legacy lease takeover advances fencing token and fences out old worker)
  21. `test_21_migration_0017_schema_integrity` (PASSED — Scenario 21: migration 0017 schema columns exist, are nullable VARCHAR(128), and support NULL legacy leases)
  22. `test_22_fencing_tokens_remain_monotonically_increasing` (PASSED — fencing token strictly increases across sequential acquisitions and releases)
  23. `test_23_cross_agent_and_cross_tenant_attempts_rejected` (PASSED — cross-tenant lease operations return HTTP 404 Action Not Found)
  24. `test_24_instance_identity_header_and_body_support` (PASSED — header X-Worker-Instance-ID and body worker_instance_id operate with identical semantics)
  25. `test_25_dispatching_null_lease_expiry_cannot_be_acquired_by_different_worker` (PASSED — Scenario 25: DISPATCHING action with NULL lease expiry rejected with 409 INCONSISTENT_LEASE_STATE)
  26. `test_26_rejected_null_expiry_acquisition_leaves_state_completely_unmodified` (PASSED — Scenario 26: rejected acquisition leaves worker identity, fencing token, action status, and outbox status unmodified)
  27. `test_27_dispatching_null_expiry_cannot_be_taken_over_by_same_agent` (PASSED — Scenario 27: same agent using different instance ID rejected with 409 INCONSISTENT_LEASE_STATE on NULL expiry)
  28. `test_28_properly_expired_lease_can_still_be_taken_over_with_higher_token` (PASSED — Scenario 28: non-NULL expired lease takeover succeeds with incremented fencing token)
  29. `test_29_legacy_null_worker_instance_plus_null_lease_expiry_handled_safely` (PASSED — Scenario 29: legacy NULL worker-instance + NULL lease expiry rejected with 409 INCONSISTENT_LEASE_STATE)
  30. `test_30_missing_expiry_recovery_produces_unknown_ambiguous_and_durable_evidence` (PASSED — Scenario 30: service-level recovery sweep moves NULL-expiry DISPATCHING action to UNKNOWN/AMBIGUOUS, records recovery reason in failure metadata, and emits PendingEvent)
  31. `test_31_normal_active_lease_renewal_and_dispatch_continue_working` (PASSED — Scenario 31: normal active leases with valid expiry continue renewing, passing gate, and reporting outcomes)
  32. `tests/integration/test_expired_lease_recovery.py::test_32_missing_expiry_discovered_and_recovered_in_sweep` (PASSED — Scenario 32: migration 0018 discover_expired_lease_tenants() discovers NULL-expiry tenant, recovery worker sweeps and quarantines action to UNKNOWN/AMBIGUOUS)

---

### 2.17 Finding 17 (P1-02): Complete Semantic Idempotency Fingerprint

- **Defect:** Previously, `compute_request_fingerprint()` computed digests over only 5 fields (`action_type`, `target_system`, `environment_id`, `payload`, `expected_outcome`). It omitted semantically meaningful fields: `agent_id`, `invocation_id`, `risk_score`, `correlation_id`, and `expires_in_seconds`. As a consequence, a caller could replay an existing idempotency key while silently altering the initiating agent identity, the risk score, the expiration TTL, the client invocation ID, or the correlation ID without triggering an idempotency conflict. Furthermore, numeric representations (`100` vs `100.0`, `0` vs `0.0`) and non-hyphenated or uppercase UUID strings were not fully normalized, risking false conflict errors on semantically identical requests.
- **Correction:**
  - **10-Field Semantic Canonical Envelope (`src/proofrail/execution/fingerprint.py`):**
    - Expanded `compute_request_fingerprint()` to cover all 10 semantically meaningful request parameters:
      1. `action_type`: stripped string.
      2. `target_system`: stripped string.
      3. `environment_id`: canonicalized UUID string.
      4. `agent_id`: canonicalized UUID string (derived from authenticated principal for agent callers).
      5. `invocation_id`: stripped string, or `None` if omitted/empty.
      6. `payload`: recursively canonicalized dictionary.
      7. `expected_outcome`: recursively canonicalized dictionary.
      8. `risk_score`: canonicalized numeric (defaults to `0` for `None` or `0.0`).
      9. `correlation_id`: stripped string, or `None` if omitted/empty.
      10. `expires_in_seconds`: canonicalized integer, or `None` if omitted.
  - **Deterministic Multi-Level Value Canonicalization (`_canonicalize_value`):**
    - Distinguishes `bool` from `int`.
    - Normalizes numeric values: `0.0` and `-0.0` map to `0`; integral floats (`val.is_integer()`) map to `int(val)` (e.g., `100.0` == `100`); non-integral floats are rounded to 10 decimal places to eliminate platform IEEE 754 precision noise.
    - Normalizes UUIDs: converts `uuid.UUID` instances, 32-character unhyphenated hex strings, 36-character hyphenated strings, uppercase strings, and strings with surrounding whitespace to canonical lowercase hyphenated UUID strings.
    - Normalizes dictionaries: stringifies keys, trims whitespace, and sorts keys lexicographically, canonicalizing all nested values recursively.
    - Preserves lists and sequences with recursively normalized items; deterministically sorts sets.
    - Backward-compatible heuristic for positional calls passing `payload` or `expected_outcome` positionally.
  - **Integration with Execution Control Service (`src/proofrail/execution/service.py`):**
    - In `ExecutionService.submit_action()`, `compute_request_fingerprint()` is called at Step 6 strictly AFTER all authentication, tenant isolation, and environment-scoped `ACTIONS_PROPOSE` checks pass (Steps 1–5).
    - For agent principals, initiating agent identity is derived from authenticated principal (`authenticated_agent_id = UUID(principal.principal_id)`) before computing the fingerprint.
    - Replay with any altered semantic field (`action_type`, `target_system`, `environment_id`, `agent_id`, `invocation_id`, `payload`, `expected_outcome`, `risk_score`, `correlation_id`, `expires_in_seconds`) raises `IdempotencyConflictError` (HTTP 409 Conflict).
    - Replay with reordered dictionary keys, numeric equivalents, or identical semantic inputs returns HTTP 200 OK with `is_replay = True`.
  - **Preservation of Stored Records & Schema Compatibility:**
    - Stored fingerprints in `execution.actions` (`VARCHAR(64)` SHA-256 hex digest) are never retroactively recalculated or overwritten.
    - Existing records maintain database schema compatibility without requiring table DDL changes.
- **Test Evidence:**
  - `tests/unit/test_execution_fingerprint.py` (9 Tests):
    1. `test_identical_parameters_produce_identical_fingerprints` (PASSED — determinism across runs)
    2. `test_uuid_string_and_object_normalization` (PASSED — UUID object and string parity)
    3. `test_payload_tampering_changes_fingerprint` (PASSED — payload changes alter digest)
    4. `test_target_system_or_action_type_change_changes_fingerprint` (PASSED — action_type and target_system alter digest)
    5. `test_all_ten_semantic_fields_independently_change_fingerprint` (PASSED — modifying each of the 10 fields independently produces distinct fingerprints)
    6. `test_dictionary_key_ordering_deep_invariance` (PASSED — multi-level nested dicts and lists of dicts maintain identical fingerprints regardless of key ordering)
    7. `test_uuid_representations_normalize_consistently` (PASSED — objects, lowercase, uppercase, non-hyphenated, and whitespace UUIDs normalize to identical fingerprints)
    8. `test_numeric_normalization_determinism` (PASSED — integer vs float equivalents: 100 == 100.0, 0 == 0.0, -0.0 == 0.0, risk_score 0 == 0.0 == None)
    9. `test_string_whitespace_trimming` (PASSED — whitespace-padded strings produce identical fingerprints to clean strings)
  - `tests/integration/test_execution_idempotency.py` (17 Tests):
    1. `test_fresh_action_submission_creates_record_and_outbox` (PASSED — fresh submission returns 201 Created)
    2. `test_idempotent_replay_returns_existing_record` (PASSED — replay returns 200 OK with is_replay=True)
    3. `test_idempotency_conflict_on_payload_mismatch` (PASSED — payload change returns 409 IDEMPOTENCY_CONFLICT)
    4. `test_cross_tenant_idempotency_isolation` (PASSED — identical idempotency key in two tenants creates separate actions)
    5. `test_concurrent_identical_submissions` (PASSED — concurrent submissions resolve cleanly to one action)
    6. `test_idempotency_conflict_on_risk_score_mismatch` (PASSED — risk_score change returns 409 IDEMPOTENCY_CONFLICT)
    7. `test_idempotency_conflict_on_expires_in_seconds_mismatch` (PASSED — expires_in_seconds TTL change returns 409 IDEMPOTENCY_CONFLICT)
    8. `test_idempotency_conflict_on_invocation_id_mismatch` (PASSED — invocation_id change returns 409 IDEMPOTENCY_CONFLICT)
    9. `test_idempotency_conflict_on_correlation_id_mismatch` (PASSED — correlation_id change returns 409 IDEMPOTENCY_CONFLICT)
    10. `test_idempotency_conflict_on_expected_outcome_mismatch` (PASSED — expected_outcome change returns 409 IDEMPOTENCY_CONFLICT)
    11. `test_idempotency_conflict_on_action_type_or_target_system_mismatch` (PASSED — action_type/target_system change returns 409 IDEMPOTENCY_CONFLICT)
    12. `test_idempotency_conflict_on_agent_id_mismatch` (PASSED — agent_id change returns 409 IDEMPOTENCY_CONFLICT)
    13. `test_idempotent_replay_with_reordered_payload_and_numeric_equivalents_succeeds` (PASSED — reordered keys and numeric equivalents return 200 OK replay)
    14. `test_unauthorized_replay_remains_rejected` (PASSED — unauthorized cross-agent replay fails closed with 403 ACCESS_DENIED)
    15. `test_legacy_record_identical_retry_succeeds` (PASSED — identical retry against legacy record returns 200 OK with is_replay=True)
    16. `test_legacy_record_changed_omitted_fields_raise_conflict` (PASSED — changing risk_score, invocation_id, correlation_id, omitting custom invocation_id, or adding expiry to a legacy action returns 409 IDEMPOTENCY_CONFLICT)
    17. `test_new_v2_submission_persists_v2_fingerprint` (PASSED — new submission persists fingerprint_version=2 and allows replay)

---

### 2.17 Finding 17: Explicit Fingerprint Versioning, Legacy Record Compatibility, and Historical v1 Canonicalization (P1-02 Final Correction)

- **Finding:**
  1. *Existing Record Compatibility & Semantic Divergence:* The previous fingerprinting algorithm covered only five fields (`action_type`, `target_system`, `environment_id`, `payload`, `expected_outcome`). The new algorithm covers ten. Pre-existing database records possess fingerprints computed using the legacy algorithm. Comparing a replay request using only the new 10-field algorithm against legacy stored fingerprints resulted in false conflict rejections or inability to safely establish replay compatibility.
  2. *Lossy Numeric Rounding & Weak Tolerances:* Arbitrary rounding of floating-point numbers to 10 decimal places (`round(val, 10)`) collapsed distinct numeric values (such as risk scores differing at the 11th decimal place) into identical fingerprints. Furthermore, a `1e-9` tolerance on legacy risk scores and a `2.0s` semantic tolerance on action TTL allowed slightly modified replays to pass as identical retries.
  3. *Unverified Identifier Provenance:* Legacy database records contain non-nullable `invocation_id` and `correlation_id` columns, but do not record provenance indicating whether those values were caller-supplied or generated automatically. Assuming `inv-...` or `corr-...` formats proved automatic generation allowed explicit caller-supplied IDs matching those formats to be omitted on replay without detection.
  4. *Historical v1 Canonicalization Drift:* v1 canonicalization in pre-P1-02 did not strip dictionary keys or strings, did not normalize UUIDs in string values, and did not cast integral floats to ints. Applying v2 canonicalization to legacy 5-field inputs altered the resulting SHA-256 hashes for historical records.
- **Correction:**
  - **Alembic Database Migration `0019_p1_fingerprint_version.py`:**
    - Adds `fingerprint_version INTEGER NOT NULL DEFAULT 1` to `execution.actions`.
    - Explicitly identifies all pre-existing actions in the database as `fingerprint_version = 1` (legacy).
    - Ensures fail-closed downgrade cleanly drops the `fingerprint_version` column.
  - **SQLAlchemy Model & Pydantic Schema Alignment:**
    - In `Action` (`src/proofrail/infrastructure/database/models/execution.py`): added `fingerprint_version: Mapped[int] = mapped_column(Integer, nullable=False, default=2, server_default="1")`.
    - In `ActionResponse` (`src/proofrail/execution/schemas.py`): added `fingerprint_version: int = 1`.
  - **Dedicated Historical v1 Canonicalization (`src/proofrail/execution/fingerprint.py`):**
    - Preserves exact pre-P1-02 canonicalization logic in `_canonicalize_value_v1`: preserves strings, floats, ints, and dict keys without stripping or UUID mutation.
    - Verified against 4 fixed golden fingerprint fixtures derived from the original implementation.
  - **Exact Payload Semantics & Deterministic Normalization (`_canonicalize_payload`):**
    - Preserves exact string values in payloads and expected outcomes without whitespace stripping (preserving whitespace-sensitive commands, paths, tokens, expressions).
    - Preserves dictionary keys without stripping; sorts keys lexicographically for determinism.
    - Preserves sequence ordering in lists and tuples; sorts sets deterministically.
    - Only genuinely typed `UUID` objects normalize to lowercase hyphenated string (`str(val).lower()`). Opaque strings resembling UUID syntax are never mutated or reinterpreted as UUIDs.
    - Applies top-level normalization to `action_type`, `target_system`, `invocation_id`, and `correlation_id` according to their documented field semantics (`strip()`); normalizes `environment_id` and `agent_id` as top-level UUIDs.
    - Applies identical conservative payload canonicalization to `expected_outcome`.
  - **Non-Lossy Float Canonicalization & Exact Numeric Normalization (`normalize_numeric`):**
    - Removed arbitrary `round(val, 10)` and removed `1e-9` floating-point tolerance.
    - Normalized numeric comparison maps `0.0`/`-0.0` to integer `0`, integral floats (`val.is_integer()`) to integer `int(val)`, and preserves exact IEEE 754 precision for all non-integral floats without loss.
  - **Fail-Closed Legacy Replay Validation (`src/proofrail/execution/service.py`):**
    - New action submissions persist `fingerprint_version = CURRENT_FINGERPRINT_VERSION` (`2`).
    - In Step 6 of `ExecutionService.submit_action()`, if an existing action has `fingerprint_version == FINGERPRINT_VERSION_V1`:
      - Invokes `self._validate_legacy_replay(existing, request, initiating_agent_id)`.
      - Validates that the legacy 5-field fingerprint matches `compute_legacy_request_fingerprint()`.
      - Validates that `agent_id` strictly matches the persisted action's `agent_id`.
      - Validates that `risk_score` matches using exact `normalize_numeric` comparison (0 tolerance; differences < 1e-9 raise HTTP 409).
      - Rejects omission of `invocation_id` or `correlation_id` on replay with HTTP 409 because format does not prove whether the identifier was autogenerated or caller-supplied; matching explicit values succeed.
      - Validates `expires_in_seconds` against persisted `(expires_at - created_at)`: requires integer TTL equivalence with zero second tolerance (differences of 1 second raise HTTP 409) and fails closed if timestamp jitter exceeds 0.25s.
      - If any validation fails or exact compatibility cannot safely be established, raises `IdempotencyConflictError` (HTTP 409 Conflict) requiring a new idempotency key.
- **Test Evidence:**
  - `tests/unit/test_execution_fingerprint.py` (15 Tests):
    - `test_unrounded_risk_score_differs_beyond_tenth_decimal` (PASSED — risk scores 0.12345678901 vs 0.12345678902 produce distinct fingerprints)
    - `test_payload_floats_differing_beyond_ten_decimals_produce_different_fingerprints` (PASSED — payload rates differing at 11th decimal place produce distinct fingerprints)
    - `test_integral_equivalence_preserved_without_lossy_rounding` (PASSED — 1 == 1.0, 0 == 0.0 == -0.0)
    - `test_legacy_fingerprint_v1_and_v2_distinction` (PASSED — legacy 5-field matches v1 and differs from v2)
    - `test_historical_v1_golden_fingerprints_match_exact_fixtures` (PASSED — reproduces all 4 fixed golden v1 digests from hardcoded constants)
    - `test_exact_payload_semantics_and_whitespace_preservation` (PASSED — exact payload string preservation, dict keys, list order, and UUID typing)
  - `tests/integration/test_execution_idempotency.py` (20 Tests):
    - `test_legacy_record_identical_retry_succeeds` (PASSED — provably identical retry against legacy record returns 200 OK with is_replay=True)
    - `test_legacy_record_changed_omitted_fields_raise_conflict` (PASSED — changing risk_score, invocation_id, correlation_id, or adding expiry to a legacy action returns 409 IDEMPOTENCY_CONFLICT)
    - `test_legacy_record_risk_score_diff_under_1e9_returns_conflict` (PASSED — risk score difference of 1e-11 < 1e-9 returns 409 IDEMPOTENCY_CONFLICT)
    - `test_legacy_record_ttl_diff_by_one_second_returns_conflict` (PASSED — TTL differing by 1 second returns 409 IDEMPOTENCY_CONFLICT; exact matching TTL returns 200 OK)
    - `test_legacy_record_explicit_generated_format_ids_omitted_return_conflict` (PASSED — omitting explicit IDs formatted like inv-... or corr-... returns 409 IDEMPOTENCY_CONFLICT; matching IDs return 200 OK)
    - `test_new_v2_submission_persists_v2_fingerprint` (PASSED — new submission persists fingerprint_version=2 and allows replay)

### 2.18 Real Payload Sanitization, Sensitive Data Protection, and Isolated Migration Testing (P1 Remediation 03 Final Correction: Isolated PostgreSQL Migration Testing & ActionAttempt Sanitizer Versioning)

- **Isolated PostgreSQL Migration Testing Architecture:**
  - Implemented `_provision_isolated_migration_db(base_revision="0019_p1_fingerprint_version", iso_db_name=None)` in `tests/integration/test_payload_sanitization.py`:
    * Generates a unique temporary database identifier: `proofrail_iso_mig_<uuid4().hex[:12]>`.
    * Encompasses the entire provisioning and test lifecycle within a single, outer protected `try/finally` block.
    * Attempts cleanup even if `CREATE DATABASE`, `init-db.sql`, or the initial Alembic upgrade fails.
    * Safely handles databases that were never successfully created without unhandled errors.
    * Terminates remaining connections via `pg_terminate_backend(pid)` before executing `DROP DATABASE IF EXISTS ... WITH (FORCE)`.
    * Preserves the original exception if cleanup also fails; does not silently replace it (attaches cleanup details via `add_note` and logs diagnostic warning).
    * Bootstraps relational schema cleanly using `docker/postgres/init-db.sql` and dynamically configures Alembic using `alembic:x.db_name`.
    * Completely eliminates mutation or downgrading of the shared application test database.
- **Protected Raw Storage Boundary & Role Isolation (Migration 0020):**
  - Migration `0020_p1_protected_payload_storage.py`:
    * Created dedicated protected table `execution.protected_dispatch_payloads` with composite primary key `(tenant_id, action_id)` referencing `execution.actions (tenant_id, id)` with `ON DELETE CASCADE`.
    * Removed `payload` column entirely from `execution.dispatch_outbox` after migrating existing rows to `protected_dispatch_payloads`. Outbox polling (`GET /api/v1/executions/outbox/pending`) and metadata queries physically cannot access or leak raw execution payloads.
    * Added `sanitized_expected_outcome JSONB` and `sanitizer_version INTEGER DEFAULT 1` to `execution.actions`.
    * Enforced and forced Row-Level Security on `execution.protected_dispatch_payloads` (`tenant_isolation_protected_dispatch_payloads`) with both `USING` and `WITH CHECK` clauses.
    * Configured least-privilege table permissions:
      - `proofrail_app`: `INSERT, DELETE` only. `SELECT, UPDATE` strictly revoked. Direct SELECT queries by `proofrail_app` trigger PostgreSQL 42501 permission denied.
      - `proofrail_dispatcher`: Dedicated protected dispatch role with `SELECT` permission only. Granted `NOBYPASSRLS`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOINHERIT`, `NOREPLICATION`.
  - Explicit offline migration rejection:
    * In `0020_p1_protected_payload_storage.py`, `upgrade()` begins with an explicit fail-closed check: if `context.is_offline_mode()`, raises `RuntimeError("Migration 0020 requires online database execution...")`. Offline SQL generation/execution (`alembic upgrade head --sql`) is safely prohibited so operators cannot generate DDL-only scripts that bypass Python-level recursive payload and metadata sanitization.
    * Offline DDL generation tests in `tests/integration/test_migrations_offline.py` and `tests/integration/test_rls_inventory.py` test up to `0019_p1_fingerprint_version` and verify that offline generation to 0020 explicitly raises `RuntimeError`. Live PostgreSQL RLS security on `protected_dispatch_payloads` is verified directly against `pg_class` and `pg_policy`.
  - Configuration & connection pool isolation (`src/proofrail/core/config.py` & `src/proofrail/infrastructure/database/session.py`):
    * Added `dispatcher_database_user`, `dispatcher_database_password`, `dispatcher_database_url_override`, and `dispatcher_database_url`.
    * Added dedicated async engine `_dispatcher_async_engine`, session factory `get_dispatcher_session_factory()`, and role validator `validate_dispatcher_connection_role()` enforcing `session_user == 'proofrail_dispatcher'`.
    * Added dispatcher credential isolation check in `Settings.validate_credential_isolation()` ensuring dispatcher passwords are secure in non-dev environments and distinct from runtime, migration, auth, and recovery credentials.
- **Historical Sensitive Data Backfill & Protection (Migration 0020):**
  - Order-preserved raw payload and expected outcome retention:
    * During `upgrade()`, Step 5 preserves raw payload in `protected_dispatch_payloads.raw_payload` (from `dispatch_outbox.payload` if present, otherwise falling back to `actions.sanitized_payload`) and raw expected outcome BEFORE dropping `dispatch_outbox.payload` and before sanitizing `actions`.
    * Ensures historical raw payloads and raw expected outcomes are never lost, while placing them strictly under the dispatcher privilege boundary.
  - Historical `actions.sanitized_payload` sanitization:
    * Older application versions may have stored unredacted payloads in `actions.sanitized_payload`. Step 6A reads all historical rows, applies recursive sanitizer v1 via `sanitize_payload()`, and persists the redacted structure back into `actions.sanitized_payload`.
    * Recursively sanitizes historical `expected_outcome` before writing to `actions.expected_outcome` and `actions.sanitized_expected_outcome`.
    * Sanitizes `error_summary` and `failure_metadata` on historical `actions`.
    * Sets `sanitizer_version = 1` across all historical actions.
  - Historical `action_attempts` sanitization:
    * Step 6B reads all historical attempt rows and recursively sanitizes all 5 sensitive columns:
      * `sanitized_response` (recursive payload sanitization via `sanitize_payload()`)
      * `sanitized_request` (recursive payload sanitization via `sanitize_payload()`)
      * `sanitized_request_headers` (recursive header/key sanitization via `sanitize_payload()`)
      * `sanitized_response_headers` (recursive header/key sanitization via `sanitize_payload()`)
      * `error_message` (credential regex redaction via `sanitize_text()`)
  - Historical `dispatch_outbox` error summary sanitization:
    * Step 6C scrubs `error_summary` via `sanitize_text()` across all pending and dispatched outbox records.
- **ActionAttempt Sanitizer-Version Metadata Tracking (Migration 0021):**
  - Migration `0021_p1_action_attempt_sanitizer_version.py` (`0021_p1_attempt_sanitizer_ver`):
    * Adds `sanitizer_version INTEGER NOT NULL DEFAULT 1` to `execution.action_attempts`.
    * Backfills historical records with `sanitizer_version = 1`.
    * Downgrade cleanly drops the `sanitizer_version` column.
  - Model & Schema mapping:
    * `ActionAttempt` model in `src/proofrail/infrastructure/database/models/execution.py` maps `sanitizer_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")`.
    * `ExecutionService.record_dispatch_outcome()` instantiates new attempts with `sanitizer_version=CURRENT_SANITIZER_VERSION` (1).
    * `ActionAttemptResponse` Pydantic model in `src/proofrail/execution/schemas.py` includes `sanitizer_version: int = 1`.
- **Fail-Closed Security Downgrade Architecture:**
  - Migration `0020_p1_protected_payload_storage.py` downgrade explicitly refuses to restore raw execution payloads to `execution.dispatch_outbox`.
  - Does not reverse the protected storage boundary automatically (preserves `execution.protected_dispatch_payloads` table and policies).
  - Drops auxiliary action columns `sanitizer_version` and `sanitized_expected_outcome` cleanly to support historical test rollbacks without ever copying sensitive data back into ordinary application-accessible tables.
- **Protected Retrieval Boundary Endpoint:**
  - Route `GET /api/v1/executions/{action_id}/dispatch/payload`:
    * Strictly requires authenticated Agent principal holding `Permission.ACTIONS_DISPATCH`.
    * Validates active `DISPATCHING` lease ownership, authoritative monotonic fencing token, and worker instance identity.
    * Retrieves raw execution payload and raw expected outcome via `get_dispatcher_session_factory()` under transaction-local tenant context (`app.current_tenant_id = tenant_id`).
- **Cancellation Metadata & Error Reason Sanitization:**
  - Added `ExecutionService.cancel_action()`:
    * Recursively sanitizes caller-provided cancellation metadata via `sanitize_payload()` before merging into `Action.failure_metadata`.
    * Sanitizes cancellation reasons via `sanitize_text()` before assigning to `Action.error_summary` and `DispatchOutbox.error_summary`.
  - Updated API route `POST /api/v1/executions/{action_id}/transitions`:
    * Dispatches to `cancel_action()` when `target_status == ActionStatus.CANCELLED.value`.
  - In `ExecutionService.transition_action_state()`:
    * Sanitizes `metadata` via `sanitize_payload()` before updating `action.failure_metadata`.
    * Sanitizes `reason` via `sanitize_text()` before updating `action.error_summary` and `outbox.error_summary`.
  - In `ActionResponse` schema:
    * Added `@field_validator("failure_metadata")` running `sanitize_payload()`.
    * Added `@field_validator("error_summary")` running `sanitize_text()`.
    * Guarantees API responses and problem details never expose raw credentials.
- **Outcome & Error Sanitization Before Persistence:**
  - In `ExecutionService.record_dispatch_outcome()`:
    * Recursively sanitizes `response_payload` using `sanitize_payload()` before assigning to `ActionAttempt.sanitized_response`.
    * Sanitizes `error_message` using `sanitize_text()` before storing in `ActionAttempt.error_message`, `Action.error_summary`, and `DispatchOutbox.error_summary`.
    * Sanitizes cancellation and state-transition reasons in `ExecutionService.transition_action_state()` and `ExecutionService.release_worker_lease()`.
- **Structured Logging Secret Leak Prevention:**
  - `JSONFormatter` and `DevelopmentFormatter` in `src/proofrail/core/logging.py`:
    * Implemented `_extract_and_sanitize_record_extra()` recursively scrubbing sensitive fields from `record.extra` dictionaries as well as direct custom `LogRecord` attributes.
    * Formats and sanitizes nested extra attributes containing passwords, API keys, authorization headers, and private keys.
- **Sanitizer Versioning & Value Detection:**
  - `SUPPORTED_SANITIZER_VERSIONS = frozenset({1})`: unsupported sanitizer versions fail closed immediately with `ValueError`.
  - Added detection of embedded Bearer tokens, DB credentials (`db_pass=`, `db_password=`), and URLs in generic string values.
- **Verification Tests Added & Suite Evidence:**
  - `tests/unit/test_payload_sanitizer.py` (16 Tests — All Passed):
    * Tests 01–16: top-level redaction, nested credentials, lists, mixed-case keys, headers/keys, non-sensitive preservation, original payload immutability, determinism, version contract, text redaction, key/value classifications, unsupported version fail-closed, embedded credentials, and logging formatters.
  - `tests/integration/test_payload_sanitization.py` (17 Tests — All Passed via Isolated Database & Live Tests):
    * `test_01_actual_migration_0020_backfills_historical_actions_and_attempts` (PASSED — executes 10-step protocol against isolated PostgreSQL database: bootstraps dedicated DB, upgrades to 0019, seeds unredacted historical records into actions, action_attempts, and dispatch_outbox; verifies offline generation fails closed with RuntimeError; executes actual Alembic `command.upgrade(cfg, "0020_p1_protected_payload")`; verifies raw payload preserved in `protected_dispatch_payloads`, `actions.sanitized_payload` redacted, all 5 `action_attempts` columns redacted, `proofrail_app` denied SELECT, `proofrail_dispatcher` can SELECT under tenant RLS, and `sanitizer_version = 1`; executes fail-closed downgrade; upgrades to `0021_p1_attempt_sanitizer_ver`; tears down isolated DB)
    * `test_02_audit_pending_events_do_not_contain_secrets` (PASSED — pending audit records store SHA-256 hashes, no secrets)
    * `test_03_worker_lease_acquire_and_outbox_exclude_secrets` (PASSED — worker lease acquire returns sanitized payload and outbox excludes payload)
    * `test_04_authorized_dispatch_retrieval_endpoint` (PASSED — authorized dispatch worker holding active lease retrieves raw payload and expected outcome via protected boundary; wrong token or instance ID rejected with 409)
    * `test_05_outcome_response_and_error_message_sanitized` (PASSED — response payload secrets and error message credentials are redacted in action_attempts, action.error_summary, outbox.error_summary, and API responses; verifies `sanitizer_version == 1`)
    * `test_06_new_action_attempt_persists_sanitizer_version_1` (PASSED — new outcome recording sets `sanitizer_version = 1` on database row)
    * `test_07_action_attempt_response_schema_validation` (PASSED — `ActionAttemptResponse` validates presence and value of `sanitizer_version`)
    * `test_08_live_db_action_attempts_sanitized_fields` (PASSED — live database `action_attempts` records contain sanitized values and valid `sanitizer_version = 1`)
    * `test_09_dispatch_outbox_payload_column_absent_in_live_db` (PASSED — confirms `payload` column does not exist on `execution.dispatch_outbox` in live database)
    * `test_10_cancellation_metadata_nested_secrets_redacted` (PASSED — cancellation metadata containing nested secrets is sanitized in database and API responses)
    * `test_11_cancellation_reason_secrets_redacted_in_action_and_outbox` (PASSED — cancellation reasons containing credentials are redacted in Action and DispatchOutbox)
    * `test_12_isolated_migration_db_cleanup_on_provisioning_failure` (PASSED — regression test verifying cleanup is attempted when provisioning fails during Alembic upgrade, handles non-existent DBs safely, and preserves original exception if cleanup also fails)
    * `test_13_historical_action_attempt_responses_and_errors_sanitized` (PASSED — historical ActionAttempt responses and error messages sanitized by migration 0020)
    * `test_14_historical_action_error_summaries_and_failure_metadata_sanitized` (PASSED — historical Action error summaries and failure metadata sanitized by migration 0020)
    * `test_15_historical_outbox_error_summaries_sanitized` (PASSED — historical DispatchOutbox error summaries sanitized by migration 0020)
    * `test_16_migration_downgrade_refuses_to_restore_raw_payloads` (PASSED — downgrade drops auxiliary columns without copying raw payloads back to dispatch_outbox)
    * `test_17_authorized_dispatch_retrieval_continues_working` (PASSED — full lifecycle with authorized raw dispatch retrieval and outcome reporting)
  - `tests/integration/test_migrations_offline.py` & `test_rls_inventory.py` (6 Tests — All Passed):
    * Verifies offline DDL generation up to 0019 and explicit offline rejection for 0020.
    * Live PostgreSQL RLS and force-RLS policy validation on `protected_dispatch_payloads`.

---

## 3. Comprehensive Verification Summary

### 3.1 Test Suite Results

```text
============================= test session starts =============================
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\axial\OneDrive\Desktop\Project\PROOFRAIL\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\axial\OneDrive\Desktop\Project\PROOFRAIL
configfile: pyproject.toml
testpaths: tests
plugins: anyio-4.16.0, asyncio-1.5.0
asyncio: mode=Mode.AUTO, debug=False, asyncio_default_fixture_loop_scope=None, asyncio_default_test_loop_scope=function
collecting ... collected 463 items

================= 462 passed, 1 skipped in 143.08s (0:02:23) ==================
```

### 3.2 Rigorous Test Categorization Breakdown

| Category | Test Count | Description |
|---|---|---|
| **Pure Unit Tests** | 98 | In-memory tests in `tests/unit/` verifying configuration security validations (51, including 23 recovery credential separation and role identity tests), context vars (1), problem details/errors (2), request fingerprinting (15 deterministic canonical fingerprinting tests), payload sanitization (16 deterministic recursive payload and text sanitization tests, version validation, embedded credentials, and structured logging extra sanitization), lifecycle state machine (8), JSON structured logging (2), and metadata schema mappings (3). Zero network, database, or filesystem dependencies. |
| **Mocked Unit Tests** | 7 | Unit tests in `tests/unit/test_dispatch_gate.py` verifying each error branch of the DispatchGate using mocked database sessions and synthetic Action instances with worker instance identity validation. |
| **Mocked / Simulated Integration Tests** | 5 | Tests located in `tests/integration/` that simulate service dependencies using `unittest.mock.patch`: 3 tests in `test_health_api.py` mocking database and redis health checks; 2 tests in `test_redis_client.py` mocking `redis.asyncio.Redis.ping`. |
| **End-to-End Tests** | 3 | Real application lifespan e2e tests in `tests/e2e/` verifying ASGI lifespan, real startup database probes, and connection pool cleanup. |
| **Live Real Integration Tests (PostgreSQL & Redis)** | 350 | Live integration tests in `tests/integration/` running against active PostgreSQL 16.6 and Redis 5.0.14 instances with zero mocks. Exercises real SQL schema constraints, composite foreign keys, RLS policies, HMAC/JWT crypto verification, administrative stored procedures, fail-closed migration rollback security, authorization evidence non-cascading referential integrity, nonce retention policies, worker lease release surrender constraints, authenticated agent/environment authorization at submission, fail-closed JWT revocation enforcement, expired lease recovery with durable database discovery, persistent round-robin cursor pagination preventing starvation, dedicated runtime role privilege boundaries (`proofrail_recovery` and `proofrail_dispatcher`), credential separation, role identity enforcement, complete worker-instance identity coordination (31 tests), migration 0018 missing lease expiry recovery discovery (32 tests), durable PostgreSQL idempotency, fingerprint versioning & semantic conflict detection (20 tests), and complete sensitive data protection, protected payload storage boundaries, offline rejection, isolated database migration execution with guaranteed cleanup on failure, and ActionAttempt sanitizer-version tracking (17 tests in `test_payload_sanitization.py`, 6 tests in `test_migrations_offline.py` and `test_rls_inventory.py`). |
| **Total Test Suite** | **463** | **462 passed, 1 skipped** (multiprocessing fork test skipped on Windows where fork is unavailable; all 462 active tests passed cleanly with 0 failures). |

### 3.3 Static Analysis & Quality Verification

| Check | Command | Exit Code | Result |
|---|---|---|---|
| Linter | `ruff check src tests migrations` | 0 | `All checks passed!` (0 errors) |
| Formatter | `ruff format --check src tests migrations` | 0 | `109 files already formatted` |
| Type Checker | `mypy src` (strict) | 0 | `Success: no issues found in 39 source files` |
| Alembic Migrations | `alembic upgrade head` | 0 | All 21 migrations applied cleanly (head: `0021_p1_attempt_sanitizer_ver`) |
| Migration Offline SQL | `alembic upgrade 0019_p1_fingerprint_version --sql` | 0 | Deterministic offline DDL script generation up to 0019 passed; 0020 explicitly requires online execution |
