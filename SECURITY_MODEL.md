# PROOFRAIL — Security Model & Zero-Trust Architecture

## 1. Zero-Trust Security Philosophy

PROOFRAIL operates under strict Zero-Trust architectural principles:
1. **Never Trust the Agent:** Autonomous LLMs are inherently non-deterministic and susceptible to jailbreaks, prompt injections, and hallucinatory states. No agent request is treated as inherently benign.
2. **Never Trust External API Responses Blindly:** HTTP 200 responses do not guarantee external state commitment; connections can sever mid-transaction.
3. **Least Privilege Execution:** AI agents never possess credentials for production systems. Credentials are held securely by PROOFRAIL in KMS envelope encryption and injected just-in-time inside sandboxed worker activities.
4. **Defense in Depth:** Security controls are enforced simultaneously at multiple layers: Gateway (Rate Limiter) $\to$ Authentication Middleware $\to$ CEL Policy Engine $\to$ Redis Fast-Lock $\to$ PostgreSQL RLS $\to$ Cryptographic Ledger $\to$ S3 WORM Compliance Lock.

---

## 2. Authentication & Identity Management (Milestone 1 Implementation)

### 2.1 Machine-to-Machine Agent Authentication
- Agents authenticate via cryptographically random API keys generated with 256 bits of entropy:
  - Format: `pr_{env}_{prefix}_{secret}` (e.g., `pr_live_a1b2c3d4_8f9a2b3c4d5e6f7a8b9c0d1e2f3a4b5c`).
  - **Prefix-Indexed O(1) Lookup:** The 8-character prefix allows instantaneous candidate lookup without full table scans or decrypting ciphertext.
  - **Storage:** Only the SHA-256 digest of the key secret is stored in PostgreSQL (`identity.api_keys.key_hash`). Plaintext secrets are displayed exactly once and never logged.
  - **Constant-Time Verification:** Key comparison uses `hmac.compare_digest` to eliminate timing side-channel vulnerabilities.
  - **Lifecycle States:** Fully audited transitions across `active`, `revoked` (immediate revocation with `revoked_at`), `expired` (`expires_at`), and `superseded` (`superseded_by_id` during automated key rotation).
  - Keys carry explicit, immutable scopes (e.g., `["actions:propose", "actions:read"]`) and are strictly partitioned to an `environment_id` and `tenant_id`.

### 2.2 Human Operator Authentication (Argon2id + JWT Sessions)
- Human operators authenticate with email and password:
  - **Password Hashing:** Enforces **RFC 9106 Argon2id** using `argon2-cffi` with standard Option 2 parameters:
    - Iterations (`time_cost`): 3
    - Memory (`memory_cost`): 65536 KiB (64 MiB)
    - Parallelism (`parallelism`): 4 threads
    - Hash length (`hash_len`): 32 bytes
    - Salt length: 16 bytes
    - **Performance Benchmark:** Empirically verified at ~111 ms per hash on production reference hardware. This provides superior ASIC/GPU attack resistance while maintaining login latency well under the 200 ms interactive threshold. Plaintext passwords never touch logs or error messages.
  - **Session Management:** Signed JWT access tokens with configurable validity windows (default: 60 minutes) carrying claims for user ID, primary tenant, authorized tenant list, organization ID, and role.
  - **Brute-Force & Lockout Safeguards:**
    - Redis-backed rate limiting tracking failed login attempts per email and IP.
    - Persistent database lockout: 5 consecutive failed logins trigger a mandatory 15-minute account lock (`locked_until`).
  - **Revocation & Logout:** Logout immediately adds the token's unique JTI to a Redis blacklist with a TTL matching token expiration, invalidating future calls.

### 2.3 Centralized Authorization & Strict Role Segregation
- Role-based permissions enforced by a centralized deny-by-default engine:
  - Organization roles: `org_admin`, `org_auditor`.
  - Tenant roles: `admin`, `security_lead`, `operator`, `auditor`.
  - Agent scopes: `actions:propose`, `actions:read`, `actions:verify`, `probes:read`.
- **Strict Separation of Privileges:** AI agents are cryptographically prohibited from acquiring human administrative permissions (`org_admin`, `admin`, `users:write`, `policies:write`, `memberships:write`). Any attempt by an agent to register another agent or alter policies fails closed with `403 Forbidden` (`ACCESS_DENIED`).
- **Environment Scoping:** Tokens and API keys scoped to non-production environments (e.g. `sandbox`) cannot authorize mutations or proposals against `production` environments.
- **Cross-Tenant Mutation Authorization Rules:**
  - *Tenant Administrator (`admin`):* Operations targeting a tenant (`create_invitation`, `revoke_invitation`, `assign_tenant_membership`, `update_membership_status`, `create_agent`, and agent API key lifecycle) must target the caller's active authorized tenant (`target_tenant_id == active_tenant_id`). Tenant admins cannot create invitations or mutate memberships/agents in other tenants; any cross-tenant mutation is rejected with `403 Forbidden` (`CROSS_TENANT_MUTATION_DENIED`).
  - *Organization Administrator (`org_admin`):* An `org_admin` can manage resources across multiple tenants within their verified organization boundary (`target_tenant.organization_id == caller.organization_id`). Attempts to target a foreign organization are rejected with `403 Forbidden` (`ORGANIZATION_BOUNDARY_VIOLATION`).
- **Tenant-Scoped Permission Inspection:**
  - `GET /identity/permissions` requires explicit tenant context via `require_tenant_id`. The caller's effective role and permissions are resolved specifically for that tenant via `principal.get_role_for_tenant(tenant_id)`. Multi-tenant users see only the permissions applicable to the specified tenant.

### 2.4 Cryptographic Invitation Provisioning & Single-Use Tokens
- **Prohibition of Unauthenticated Registration:** Public anonymous self-registration without a verified cryptographic invitation is prohibited (`403 Forbidden`). Unauthenticated callers cannot supply arbitrary tenant IDs or administrative roles.
- **Admin-Issued Cryptographic Invitations:** Tenant administrators generate invitations via `POST /api/v1/identity/invitations`:
  - 256 bits of cryptographic entropy (`secrets.token_urlsafe(32)`).
  - Storage: Only the SHA-256 digest (`token_hash`) is persisted in `identity.user_invitations`.
  - Mandatory expiration (default: 72 hours).
- **Atomic Single-Use Claiming:** Invitations are accepted via `POST /api/v1/auth/invitations/accept`:
  - Verified via `identity.lookup_invitation_by_token_hash`.
  - Claimed atomically using PostgreSQL `identity.claim_user_invitation` procedure (`WHERE status = 'pending' AND expires_at > clock_timestamp()`), eliminating race conditions and preventing replay attacks.
  - Generates the human user profile and creates an initial active `identity.tenant_memberships` record for the designated tenant and role.

### 2.5 Real-Time Multi-Tenant Memberships & Zero-Delay Stale Session Revocation
- **Explicit Multi-Tenant Memberships (`identity.tenant_memberships`):**
  - Tenant membership is explicitly modeled with its own unique `(user_id, tenant_id)` constraint, assigned role, and lifecycle status (`active`, `suspended`, `revoked`).
  - **No Role Inheritance Across Tenants:** A user who is an `admin` in Tenant A and an `operator` in Tenant B cannot exercise administrative privileges in Tenant B.
  - **Email Equality Does Not Imply Shared Lifecycle:** Distinct accounts sharing an email across different tenants maintain completely independent lifecycles, passwords, and lockout tracking.
- **Zero-Delay Stale JWT Revalidation:**
  - Standard JWT tokens are stateless, creating a vulnerability window if a user is deactivated or their tenant membership is revoked before token expiry.
  - PROOFRAIL enforces **real-time membership revalidation** on every authenticated request inside `require_authenticated_principal`:
    - Fast path: Redis session cache lookup `auth:membership:{user_id}:{tenant_id}` with short TTL.
    - Authoritative path: Database verification via `identity.lookup_user_membership`.
    - If user `is_active` is `false`, the request fails immediately with `401 Unauthorized` (`USER_DEACTIVATED`).
    - If tenant membership status is `suspended` or `revoked`, the request fails immediately with `403 Forbidden` (`MEMBERSHIP_INACTIVE`).
    - If the user's role in the tenant was modified, the effective principal role is updated dynamically in-flight (`dataclasses.replace`), eliminating privilege retention.
    - Status modifications (`PATCH /identity/memberships/...`, `POST /identity/users/{id}/deactivate`) immediately evict Redis cache entries (`invalidate_user_membership_cache`).
- **Dual-Tenant User Deactivation Semantics:**
  - *Tenant Admin Scope (`POST /identity/users/{user_id}/deactivate`):* When invoked by a tenant admin, only the user's membership for that specific tenant is revoked (`status = 'revoked'`). The user's global account (`users.is_active = true`) remains intact, preserving authorized access to any other tenants where the user holds an active membership.
  - *Org Admin Scope (`POST /identity/users/{user_id}/deactivate-global` or `POST /identity/users/{user_id}/deactivate`):* When invoked by an organization administrator, the user is deactivated globally across the organization (`users.is_active = false`), terminating all sessions and denying authentication across all member tenants.

### 2.6 Database-Enforced Authorization Context & Cryptographic Assertion Hardening (Remediations 11 & 12)
- **Elimination of Database-Level Caller Trust:** In multi-tenant database designs, stored procedures running with elevated rights (`SECURITY DEFINER`) often receive tenant IDs as parameters or rely on session variables (`app.current_tenant_id`). Because the general runtime role (`proofrail_app`) executes these functions and can set session variables, a compromised application process or SQL injection vulnerability could invoke administrative procedures targeting arbitrary foreign tenants.
- **Cryptographic Assertion Architecture (`identity.verify_admin_authorization`):**
  - PROOFRAIL enforces that the PostgreSQL database engine independently validates the caller's authority, operation parameters, and live database state before executing administrative mutations.
  - Before invoking any administrative stored procedure (`admin_create_invitation`, `admin_create_agent`, `admin_create_agent_api_key`, `admin_assign_membership`, `admin_update_membership_status`, `admin_deactivate_user_account`, `admin_revoke_invitation`, `admin_revoke_api_key`), the backend service generates a cryptographically signed HMAC-SHA256 assertion token.
  - **Payload Structure (v2 Format):**
    $$\text{Payload} = \text{v2} : \text{key\_id} : \text{caller\_id} : \text{role} : \text{org\_id} : \text{tenant\_id} : \text{action} : \text{target\_tenant\_id} : \text{target\_org\_id} : \text{exp} : \text{nonce} : \text{digest}$$
    $$\text{Token} = \text{Payload} \,\|\, \text{HMAC-SHA256}(\text{Secret}, \, \text{Payload})$$
  - **Non-Short-Circuiting Fixed-Iteration Byte Comparison & Boundary Realities:**
    - The PostgreSQL verifier strictly eliminates premature string termination timing leaks:
      1. Signature format is validated against regex `^[0-9a-fA-F]{64}$` to guarantee exact 64-character hexadecimal encoding.
      2. Both the expected HMAC signature and caller-supplied signature are decoded into `bytea` (32 raw bytes).
      3. A bitwise XOR loop iterates through all 32 bytes unconditionally without early exit:
         ```sql
         v_diff := 0;
         FOR v_i IN 0..31 LOOP
             v_diff := v_diff | (get_byte(v_expected_bytes, v_i) # get_byte(v_sig_bytes, v_i));
         END LOOP;
         IF v_diff != 0 THEN
             RAISE EXCEPTION 'Invalid authorization token signature';
         END IF;
         ```
      4. *Defensible Boundary Definition:* While this PL/pgSQL loop ensures fixed iterations regardless of where byte mismatches occur, interpreted PL/pgSQL running in userland backend processes cannot guarantee instruction-level or cache-line constant-time execution against sophisticated local side-channel analysis. Formal constant-time primitives reside at the C/OpenSSL layer (`hmac.compare_digest`). The database boundary acts as a fail-closed integrity control that emits uniform error messages without partial match leakage.
  - **Authoritative Wall-Clock Expiration & 60-Second Window:**
    - Expiration is evaluated against wall-clock time using `clock_timestamp()` (which reflects current system time during statement execution, immune to transaction start freezing).
    - Fractional-second banker's rounding is eliminated by computing `v_now_epoch := floor(extract(epoch from clock_timestamp()))::bigint;`.
    - Stored procedures enforce a strict maximum lifetime ceiling:
      $$v\_now\_epoch < v\_exp \le (v\_now\_epoch + 60)$$
    - Expired tokens ($v\_exp \le v\_now\_epoch$) fail closed immediately with `Authorization token has expired`.
    - Tokens expiring beyond 60 seconds from current clock time ($v\_exp > v\_now\_epoch + 60$) are rejected with `lifetime exceeds maximum allowed window of 60 seconds`.
    - Python layer `generate_admin_auth_token` enforces $1 \le \text{valid\_seconds} \le 60$.
  - **End-to-End Actual Stored-Procedure Digest Verification:**
    - To prevent parameter tampering in SQL calls, tokens embed a SHA-256 digest of canonically serialized arguments (`compute_operation_digest`).
    - The database function recomputes this digest from its own SQL arguments and enforces strict equality (`token_digest == computed_digest`).
    - Verified by invoking all 8 actual stored procedures through `proofrail_app` across UUIDs, NULLs, empty strings, timestamps/offsets, Unicode UTF-8, JSON arrays, and key-sorted objects. Tampering with any parameter causes immediate rejection with `Operation parameter digest mismatch`.
  - **Replay Protection with Atomic Nonce Consumption:**
    - `identity.consumed_assertion_nonces` stores consumed nonces under a unique constraint.
    - PostgreSQL atomically executes `INSERT INTO identity.consumed_assertion_nonces ... ON CONFLICT (nonce) DO NOTHING;` under `verify_admin_authorization`. If zero rows are inserted, execution is terminated immediately (`replay detected`).
  - **Caller Identity & State Revalidation Against Database State:**
    - The database independently verifies that:
      1. Caller user account exists and `is_active = true`.
      2. Caller holds an active membership (`status = 'active'`) with matching role in the asserted tenant.
      3. Target tenant exists and `status = 'active'`.
      4. Organization admins belong to the asserted organization, and target tenant belongs to that organization.
      5. The bootstrap role is strictly scoped to initial provisioning actions (`assign_membership`, `create_agent`, `create_agent_api_key`).
  - **Dynamic Secret Provisioning, Audit Inspection & Atomic Rotation:**
    - Secret keys are stored in `identity.internal_auth_secrets` with fields `key_id`, `secret`, `is_active`, `created_at`, `retired_at`.
    - Production and staging environments strictly require explicitly supplied `INTERNAL_AUTH_KEY_ID` and `INTERNAL_AUTH_SECRET` (at least 32 bytes, non-default), failing closed if missing.
    - Provisioning CLI (`scripts/provision_auth_secret.py`) provides `list-keys` metadata inspection (displaying key ID, active status, creation and retirement timestamps without leaking secret bytes).
    - Key rotation supports atomic `--retire-all-other-keys` to prevent leaving unintended active credentials.
    - Direct table access is completely denied (`REVOKE ALL`) from `proofrail_app` and `proofrail_auth`, accessible exclusively to `proofrail_identity_fn_owner`.
- **Isolation of Pre-Auth Lookups (`proofrail_auth`):**
  - Runtime role `proofrail_app` has `EXECUTE` revoked on all pre-authentication candidate lookup procedures (`lookup_user_for_auth`, `lookup_user_memberships`, `lookup_user_membership`, and `lookup_api_key_by_prefix`).
  - Pre-auth lookups are granted exclusively to dedicated pre-authentication role `proofrail_auth`.
  - `proofrail_app` cannot enumerate user credentials or probe API key candidates by prefix.

---

## 3. Cryptographic Evidence, Privacy & Data Protection Realities

### 3.1 Privacy Realities & Rejection of Blanket Compliance Claims
PROOFRAIL provides technical controls designed to assist organizations in meeting regulatory obligations (such as GDPR Article 17 and PCI-DSS Requirement 3). However:
- PROOFRAIL **does not claim automatic GDPR or PCI-DSS compliance**. Total compliance is an organizational, legal, and operational status governed by data controllers.
- **Keyed Digests Are Pseudonymized, NOT Anonymous:** In European data protection jurisprudence (CJEU Breyer and Article 29 Working Party), cryptographic digests constitute pseudonymized personal data. If the underlying data contains structured high-entropy identifiers, correlation or linkage is possible if the key is exposed.

### 3.2 Two-Stream Evidence Architecture
- **Stream A: Keyed Cryptographic Wire Digest (Permanent Non-Repudiation):**
  - Compute a keyed MAC over the canonicalized wire payload using a high-entropy tenant salt managed in cloud KMS:
    $$H_{\text{payload}} = \text{BLAKE3-MAC}\Big(\text{TenantAuditSecret}, \, \text{CanonicalRawPayload}\Big)$$
  - Plaintext raw payload is NEVER stored in the permanent database.
- **Stream B: Sanitized Operational View (PostgreSQL JSONB):**
  - Payloads stored in `execution.actions` pass through a deterministic PII/secret sanitizer before persistence (masking credit cards, stripping secrets, tokenizing direct identifiers).
- **Stream C: Ephemeral Raw Forensic Vault:**
  - Encrypted raw network captures are stored in an S3 bucket with per-record envelope keys (AES-256-GCM) and a 14-day lifecycle expiration.
  - Data erasure is enabled via **Crypto-Shredding** (deleting the record's encryption key from KMS renders the capture irrevocably undecryptable).

---

## 4. Cryptographic Key Management & HSM Provider Topology

### 4.1 Supported Signing Providers
Standard AWS KMS does not support Ed25519 asymmetric keys. PROOFRAIL specifies supported cryptographic providers:
1. **Primary Enterprise Provider:** **HashiCorp Vault Transit Secrets Engine** (Key type: `ed25519`).
2. **Dedicated Cloud HSM:** **AWS CloudHSM** via PKCS#11 (`CKM_EDDSA`) or **Google Cloud KMS** (`EC_SIGN_ED25519`).
3. **AWS KMS Fallback:** If standard AWS KMS is required without CloudHSM or Vault, the signing key must be configured as **`ECC_NIST_P256`** with **`ECDSA_SHA_256`**.

### 4.2 Cryptographic Lifecycle Operations
- **Signing:** Periodic Merkle roots are digested with BLAKE3 and signed via the Vault/HSM transit endpoint.
- **Verification:** Offline tool `proofrail-verify` loads public key (RFC 8032 format) and verifies signature.
- **Rotation:** Automated annual rotation; historical signatures remain verifiable via versioned keys (`key_version`).
- **Compromise Recovery:** Administrator invokes emergency key archiving in Vault; a new key version is generated; a revocation certificate is published to public transparency logs (Rekor); unsealed records are re-anchored.

---

## 5. Threat Boundaries for Privileged Database Access & WORM Storage

### 5.1 Scope of In-Database Triggers
- PostgreSQL database triggers (`prevent_evidence_tampering()`) strictly protect against **application-level SQL injection** and **compromised runtime service accounts**.
- **Recognized Limitation:** Triggers do not prevent a database superuser (`postgres`) or cloud administrator with console access from disabling triggers or altering disk volumes.

### 5.2 Non-Repudiation via S3 Object Lock & HSM Signing
To provide true non-repudiation independent of database administrators:
1. **Periodic Merkle Anchoring:** Every 1 hour, a background activity computes a Merkle Tree across all evidence records generated in the window.
2. **Hardware Security Module (HSM) Signing:** The Merkle root is digitally signed using an asymmetric key managed in an HSM/Vault. The private key cannot be exported or viewed by DBAs.
3. **Immutable S3 WORM Storage (Compliance Mode):** The signed manifest is exported to Amazon S3 with **Object Lock in COMPLIANCE Mode**. In Compliance Mode, AWS prevents deletion or overwriting of the object—even by the AWS root account—until the retention period expires.

---

## 6. Multi-Tenancy Security Boundaries & Milestone 1 Realization

### 6.1 PostgreSQL Custom Setting (`app.current_tenant_id`) & RLS Policy Boundary
Multi-tenant isolation at the database layer is implemented using PostgreSQL Row-Level Security (RLS) driven by transaction-local context:
$$\text{set\_config('app.current\_tenant\_id', } :tenant\_id\text{, true)}$$

**Milestone 1 Authentication-Derived Tenant Context:**
- Tenant context is **derived strictly from verified credentials** (validated Agent API keys or signed Human JWT session tokens).
- Unauthenticated requests in production and staging fail closed immediately (`401 Unauthorized` / `403 Forbidden`).
- Caller-supplied `X-Tenant-ID` headers are strictly verified against the authenticated principal's authorized memberships (`principal.is_authorized_for_tenant()`). If an unauthorized tenant is requested, the request is rejected with `403 Forbidden` (`TENANT_ISOLATION_VIOLATION`).
- Caller-supplied `X-Authenticated-Principal` headers are rejected and ignored in production and staging environments.

### 6.2 Pre-Authentication Security Definer Boundary (Zero RLS Bypass)
To support O(1) prefix lookup of API keys, human user credential verification, and invitation validation before the tenant identity is established:
1. `identity.api_keys`, `identity.users`, `identity.tenant_memberships`, and `identity.user_invitations` enforce strict, uncompromised RLS:
   $$\text{USING (tenant\_id = NULLIF(current\_setting('app.current\_tenant\_id', true), '')::UUID)}$$
   $$\text{WITH CHECK (tenant\_id = NULLIF(current\_setting('app.current\_tenant\_id', true), '')::UUID)}$$
2. **Elimination of Caller-Settable Bypass Variables:** The system contains zero references to `app.is_authenticating`. No unauthenticated caller or runtime role can manipulate GUC variables to bypass tenant boundaries.
3. **Dedicated PostgreSQL `SECURITY DEFINER` Procedures & Least-Privilege Separation:** Pre-authentication lookups and administrative state transitions execute strictly via controlled stored procedures in the `identity` schema:
   - **Dedicated Function Owner:** Owned exclusively by `proofrail_identity_fn_owner` (`NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT, NOREPLICATION, NOBYPASSRLS`).
   - **Immutable Execution Context:** `SET search_path = identity, pg_temp` on all procedures to eliminate search path injection attacks.
   - **Role Separation between Authentication and Runtime:**
     - Pre-authentication credential resolution executes exclusively via dedicated database role `proofrail_auth` (`get_auth_db_session`).
     - `proofrail_auth` possesses **ZERO direct DML permissions** (no INSERT, UPDATE, or DELETE on any table). Direct table SELECT is limited to non-sensitive columns of `identity.users` and `identity.tenants`.
     - Sensitive credential lookup functions (`identity.lookup_user_for_auth`, `identity.lookup_user_memberships`, `identity.lookup_user_membership`) have execution strictly REVOKED from general runtime role `proofrail_app`.
     - Administrative state transition and provisioning procedures (`admin_assign_membership`, `admin_update_membership_status`, `admin_deactivate_user_account`, `admin_revoke_invitation`, `admin_revoke_api_key`, `admin_create_invitation`, `admin_create_agent`, `admin_create_agent_api_key`) are granted to `proofrail_app` and strictly REVOKED from `proofrail_auth`.
     - Zero privileges granted to `PUBLIC`.
   - **Complete Elimination of Direct Table-Level Privileges:**
     - All table-level privileges across all 8 tables in schema `identity` are REVOKED from `proofrail_app`, `proofrail_auth`, and `PUBLIC`. `information_schema.role_table_grants` contains **ZERO table-level grants** in schema `identity`.
     - `identity.users`: Zero direct INSERT and DELETE for both roles. Zero direct UPDATE for `proofrail_auth`. Narrow UPDATE strictly on `(full_name, updated_at)` for `proofrail_app`. Direct updates to `password_hash`, `role`, `tenant_id`, `is_active`, `failed_login_attempts`, or `locked_until` are prohibited at the database engine level.
     - `identity.tenant_memberships`: Zero direct INSERT, UPDATE, or DELETE for both roles. Column SELECT on non-sensitive columns only.
     - `identity.api_keys` and `identity.user_invitations`: Zero direct INSERT, UPDATE, or DELETE for both roles. Direct SELECT strictly excludes `key_hash` and `invitation_token_hash`. API keys and user invitations are provisioned exclusively via controlled procedures `identity.admin_create_agent_api_key` and `identity.admin_create_invitation`.
     - `identity.agents`: Zero direct INSERT, UPDATE, or DELETE for both roles. Column SELECT on non-sensitive columns only. Agents are provisioned exclusively via controlled procedure `identity.admin_create_agent`.
     - `identity.tenants`, `identity.organizations`, `identity.environments`: Scoped column-level SELECT and INSERT only. Zero direct UPDATE or DELETE.
   - **Password Hash Column Protection:**
     - Table-level `SELECT` on `identity.users` is REVOKED from `proofrail_app`.
     - `proofrail_app` and `proofrail_auth` hold column-level `SELECT` strictly on non-sensitive columns, explicitly excluding `password_hash`.
     - In SQLAlchemy ORM: `User.password_hash` is declared with `deferred=True`, guaranteeing that standard ORM selects never project `password_hash`.
   - **Zero Default Privileges for `proofrail_app` in `identity` Schema:**
     - `ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA identity` revoked for tables and sequences. Future identity tables remain inaccessible to `proofrail_app` until explicit, audited grants are applied via migration.
   - **Tightened Function-Owner RLS Policies:**
     - RLS policies on `proofrail_identity_fn_owner` are tightened to minimal necessary operations (`status = 'active'`, `revoked_at IS NULL AND is_active = true`, `is_claimed = false AND is_revoked = false AND expires_at > clock_timestamp()`).
   - **Hardened Procedural Security (`identity.configure_function_acl`):**
     - Configuration of function ACLs during migrations is executed via trusted procedure `identity.configure_function_acl` owned by `postgres` and callable strictly by `proofrail_migrator`:
     - Enforces an allowlist of canonical security definer signatures.
     - Execution on `configure_function_acl` is revoked from `PUBLIC` and `proofrail_app`.
   - **Fail-Closed Service Layer Authorization:**
     - All administrative functions (`create_invitation`, `revoke_invitation`, `assign_tenant_membership`, `update_membership_status`, `revoke_tenant_user_membership`, `deactivate_user_globally`, `deactivate_user`, `create_agent`, `create_agent_api_key`, `rotate_agent_api_key`, `revoke_agent_api_key`) require mandatory `caller_principal: AuthenticatedPrincipal`. Missing principal fails closed immediately with `AuthorizationError`.
     - Direct system bootstrapping is isolated to `bootstrap_agent_api_key`, requiring explicit `INTERNAL_BOOTSTRAP_TOKEN`.
   - **Residual Risk Disclosure (Shared Process Memory):**
     - Authentication and general runtime currently execute within the same application service/process boundary. Memory-level inspection vulnerabilities (such as arbitrary memory read bugs or core-dump exposure) could theoretically expose in-flight credentials. A dedicated out-of-process authentication gateway or sidecar is not implemented or deployed; treat it as a future architectural hardening item, not a completed Milestone 2 deliverable.
4. The authentication pipeline validates credentials and immediately binds the verified `tenant_id` to `app.current_tenant_id` via transaction-local setting before any business database operations are permitted.
5. In production and staging, all business operations use `get_db_session`, which fails closed if no authenticated tenant context exists.

### 2.7 Production Configuration Hardening & Environment Fail-Closed Rules (Remediations 14 & 15)
- **Mandatory Explicit Environment:**
  - `ENVIRONMENT` configuration is mandatory with zero implicit default.
  - Initializing `Settings` without an explicitly specified, valid environment fails closed immediately (`ValidationError`).
  - Permitted environments: `development`, `testing`, `staging`, `production`. Arbitrary aliases (`prod`, `stage`, `sandbox`) are rejected immediately.
  - Staging and production strictly prohibit default development credentials, fallback tenant IDs, and debug mode.
- **Cryptographic Secret Generation & Secret-Manager Injection:**
  - Production `SECRET_KEY` and `INTERNAL_AUTH_SECRET` must never be hardcoded, generated automatically at application startup, or committed to source control.
  - Secrets must be generated out-of-band using an approved CSPRNG:
    ```bash
    python -c "import secrets; print(secrets.token_urlsafe(32))"
    ```
  - Injected exclusively via enterprise secret managers (HashiCorp Vault, AWS Secrets Manager, Google Cloud Secret Manager).
  - Secrets are never logged or exposed in error messages.
- **Distinction Between Structural Heuristics and Cryptographic Randomness:**
  - The configuration engine applies structural smoke-tests: minimum length $\ge 32$, character diversity $\ge 12$, and Shannon entropy $\ge 3.5\text{ bits/char}$.
  - *Security Guarantee:* These checks are heuristic structural filters to detect trivial, repeated, or low-diversity strings. They do not substitute for CSPRNG generation or prove mathematical randomness. True cryptographic unpredictability is guaranteed by CSPRNG generation and secure out-of-band management.

