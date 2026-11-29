# PROOFRAIL — API Specification & Integration Protocols

## 1. Overview & Protocol Architecture

PROOFRAIL provides two primary ingress interfaces:
1. **REST / JSON API (OpenAPI 3.1):** Universal HTTP interface for agent frameworks, web applications, and backend services.
2. **Model Context Protocol (MCP):** Native tool-calling protocol for MCP-compliant hosts (Claude Desktop, Cursor, AI IDEs, autonomous swarms) over Server-Sent Events (SSE) and stdio.

All REST endpoints are rooted at `/api/v1`. Authentication requires an API key in the `Authorization` header:
```http
Authorization: Bearer pr_live_9f8a7c6e5d4b3a2f1e0d9c8b7a6f5e4d
```

---

## 2. Core REST API Endpoints

### 2.1 Propose an Action
Submits an action proposal from an AI agent for policy evaluation, approval routing, durable execution, and independent verification.

- **Method / Path:** `POST /api/v1/actions/propose`
- **Query Parameters:**
  - `wait_timeout_seconds` (integer, optional, default: 0): If set (e.g., 5), gateway holds the connection for up to N seconds polling for completion. If execution takes longer, returns `HTTP 202 Accepted`.
- **Headers:**
  - `Content-Type: application/json`
  - `Authorization: Bearer <api_key>`
  - `Idempotency-Key: <client_invocation_uuid>` (UUIDv7 or explicit attempt nonce)
  - `X-Environment: production | staging | development`
- **Request Body Schema:**
  ```json
  {
    "action_type": "stripe.charges.refund",
    "target_system": "stripe",
    "invocation_id": "inv_018f92a4-7c1b-789a-bcde-123456789abc",
    "payload": {
      "charge_id": "ch_3N4xYz2eZvKYlo2C1g9uABCD",
      "amount_cents": 12000,
      "reason": "customer_requested_cancellation"
    },
    "expected_outcome": {
      "assertions": [
        {
          "target_path": "charge.status",
          "operator": "EQUALS",
          "expected_value": "refunded"
        },
        {
          "target_path": "charge.amount_refunded",
          "operator": "GREATER_OR_EQUAL",
          "expected_value": 12000
        }
      ]
    },
    "correlation_id": "conv_step_8829_agent_4",
    "timeout_seconds": 300
  }
  ```

- **Responses:**
  - **`HTTP 202 Accepted` (Standard Default Response for Newly Accepted Action):**
    ```json
    {
      "action_id": "7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b",
      "operation_id": "018f92a4-7c1b-789a-bcde-987654321def",
      "status": "PENDING_APPROVAL",
      "idempotency_key": "9f4a8b...3c",
      "policy_decision": {
        "effect": "REQUIRE_APPROVAL",
        "risk_score": 0.85,
        "matched_policy_id": "pol_9281a8b4",
        "reason": "Financial transaction exceeds $100.00 automated threshold in production."
      },
      "approval_request_id": "appr_12984b72",
      "tracking_urls": {
        "status_url": "/api/v1/actions/7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b",
        "stream_url": "/api/v1/actions/7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b/stream",
        "evidence_url": "/api/v1/evidence/7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b/receipt"
      },
      "created_at": "2026-11-18T17:15:00.124Z"
    }
    ```
  - **`HTTP 409 Conflict` (Active In-Flight Duplicate or Pending Approval):**
    ```http
    HTTP/1.1 409 Conflict
    Retry-After: 5
    Location: /api/v1/actions/7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b
    ```
    ```json
    {
      "type": "https://proofrail.dev/errors/duplicate-in-flight",
      "title": "Action In Progress or Pending Approval",
      "status": 409,
      "detail": "An identical action proposal with idempotency key '9f4a8b...3c' is currently executing or awaiting approval. No duplicate execution or approval request was created.",
      "action_id": "7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b",
      "current_status": "PENDING_APPROVAL",
      "approval_request_id": "appr_12984b72",
      "retry_after_seconds": 5
    }
    ```
  - **`HTTP 200 OK` (Terminal Success Replay or Fast Path with `wait_timeout_seconds`):**
    ```http
    HTTP/1.1 200 OK
    Content-Type: application/json
    Idempotency-Replayed: true
    ```
    ```json
    {
      "action_id": "7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b",
      "operation_id": "018f92a4-7c1b-789a-bcde-987654321def",
      "status": "VERIFIED_SUCCESS",
      "execution_result": {
        "http_status": 200,
        "latency_ms": 142,
        "sanitized_response": {
          "id": "re_3N4xYz2eZvKYlo2C1g9uXYZW",
          "status": "succeeded"
        }
      },
      "verification_result": {
        "verified": true,
        "probe_number": 1,
        "mode": "DIRECT_QUERY",
        "observed_state": {
          "charge": {
            "status": "refunded",
            "amount_refunded": 12000
          }
        },
        "probed_at": "2026-11-18T17:15:00.890Z"
      },
      "evidence_block_hash": "c48f98a72b...19e"
    }
    ```
  - **`HTTP 403 Forbidden` (Terminal Rejection Replay):**
    ```http
    HTTP/1.1 403 Forbidden
    Content-Type: application/json
    Idempotency-Replayed: true
    ```
    ```json
    {
      "type": "https://proofrail.dev/errors/policy-violation",
      "title": "Action Prohibited by Policy",
      "status": 403,
      "detail": "Agent is not authorized to invoke 'aws.iam.attach_role_policy' in environment 'production'.",
      "policy_id": "pol_security_baseline_01",
      "risk_score": 1.0
    }
    ```
  - **`HTTP 502 Bad Gateway` (Terminal Verification Failure Replay):**
    ```http
    HTTP/1.1 502 Bad Gateway
    Content-Type: application/json
    Idempotency-Replayed: true
    ```
    ```json
    {
      "type": "https://proofrail.dev/errors/verification-failed",
      "title": "Action Verification Failed",
      "status": 502,
      "detail": "Action mutation completed but ground-truth verification proved the external state did not match expected assertions.",
      "action_id": "7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b",
      "recovery_status": "RECONCILED"
    }
    ```
  - **`HTTP 409 Conflict` (Mismatched Payload for Existing Invocation ID):**
    ```http
    HTTP/1.1 409 Conflict
    Content-Type: application/problem+json
    Retry-After: 0
    ```
    ```json
    {
      "type": "https://proofrail.dev/errors/idempotency-payload-mismatch",
      "title": "Idempotency Payload Mismatch",
      "status": 409,
      "detail": "An action proposal with invocation_id 'inv_9921_turn_3' already exists with a different canonical payload hash. Resubmission of an existing invocation ID with modified attributes is rejected.",
      "existing_action_id": "7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b"
    }
    ```
  - **`HTTP 503 Service Unavailable` (Ingress Frozen During Database Failover / Re-Seeding):**
    ```http
    HTTP/1.1 503 Service Unavailable
    Content-Type: application/problem+json
    Retry-After: 10
    X-Proofrail-State: INGRESS_FROZEN
    ```
    ```json
    {
      "type": "https://proofrail.dev/errors/ingress-frozen",
      "title": "Ingress Temporarily Frozen",
      "status": 503,
      "detail": "Platform is undergoing controlled primary failover and fencing counter synchronization. Ingress traffic is frozen. Retry after 10 seconds."
    }
    ```

---

### 2.2 Forensic Crypto-Shred Verification Endpoint

`GET /api/v1/evidence/{action_id}/shred-status`

Verifies that a record's ephemeral encryption key (DEK) has been destroyed and that plaintext cannot be recovered:

- **Response `HTTP 410 Gone` (Crypto-Shredding Verified):**
  ```json
  {
    "action_id": "7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b",
    "shred_status": "DEK_UNAVAILABLE_PAYLOAD_SHREDDED",
    "is_shredded": true,
    "shredded_at": "2026-11-19T02:00:00Z",
    "hash_chain_status": "INTACT_AND_VERIFIABLE",
    "stream_a_block_hash": "c48f98a72b...19e",
    "detail": "The per-record DEK has been zeroed. Plaintext payload cannot be decrypted from S3 or backups. Mathematical integrity of the audit hash chain is confirmed."
  }
  ```

---

### 2.3 Model Context Protocol (MCP) Server Specification

When an AI model in Claude Desktop or Cursor invokes a tool through PROOFRAIL's MCP server:

#### Tool Invocation with Immediate Execution & Verification
```json
{
  "content": [
    {
      "type": "text",
      "text": "Action 'stripe.charges.refund' executed and INDEPENDENTLY VERIFIED. External state confirms charge ch_3N4xYz2eZvKYlo2C1g9uABCD is refunded. Evidence receipt anchored at block c48f98a72b...19e."
    }
  ],
  "isError": false
}
```

#### Tool Invocation Suspended for Long-Running Human Approval
When an action requires human review, PROOFRAIL immediately returns an intermediate completion to prevent MCP client timeouts:
```json
{
  "content": [
    {
      "type": "text",
      "text": "Action 'stripe.charges.refund' requires human authorization under policy 'pol_9281a8b4'. Proposal suspended under tracking ID '7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b'. An operator has been notified. Once approved and verified, notifications will be delivered out-of-band."
    }
  ],
  "isError": false
}
```

---

## 3. Milestone 1 — Identity, Authentication & Authorization Endpoints

### 3.1 Human Authentication (`/api/v1/auth`)

#### User Registration: `POST /api/v1/auth/register`
**Policy Enforcement:** Unauthenticated public self-registration without a verified cryptographic invitation is prohibited to prevent unauthorized privilege escalation and rogue tenant access.
- **Request Headers:** `Content-Type: application/json`
- **Responses:**
  - `HTTP 403 Forbidden`: Always returned for anonymous callers attempting unverified registration (`detail: "Public self-registration without a verified invitation is prohibited. Account creation requires an admin-issued invitation token via /auth/invitations/accept."`).

#### Claim Invitation & Create User: `POST /api/v1/auth/invitations/accept`
Accepts an administrator-issued cryptographic invitation, sets user password, creates the profile, and assigns the initial active tenant membership.
- **Request Headers:** `Content-Type: application/json`
- **Request Body:**
  ```json
  {
    "invitation_token": "inv_x8K9m2P..._secure_entropy_32_bytes",
    "password": "SecurePassword123!",
    "full_name": "Jane Operator"
  }
  ```
- **Responses:**
  - `HTTP 200 OK`:
    ```json
    {
      "user_id": "018f92a4-7c1b-789a-bcde-123456789abc",
      "email": "jane@acme.com",
      "tenant_id": "018f92a4-7c1b-789a-bcde-000000000001",
      "role": "operator",
      "status": "active"
    }
    ```
  - `HTTP 400 Bad Request`: Invalid or expired invitation token.
  - `HTTP 409 Conflict`: Invitation has already been claimed (replay protection).

#### Human Login: `POST /api/v1/auth/login`
Authenticates human credentials using RFC 9106 Argon2id with Redis brute-force tracking and persistent account lockout.
- **Request Body:**
  ```json
  {
    "email": "operator@acme.com",
    "password": "SecurePassword123!",
    "tenant_id": "018f92a4-7c1b-789a-bcde-123456789abc"
  }
  ```
- **Responses:**
  - `HTTP 200 OK`:
    ```json
    {
      "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
      "token_type": "bearer",
      "expires_at": "2026-11-20T01:30:00Z",
      "user_id": "018f92a4-7c1b-789a-bcde-123456789abc",
      "email": "operator@acme.com",
      "role": "operator",
      "tenant_id": "018f92a4-7c1b-789a-bcde-123456789abc",
      "authorized_tenants": ["018f92a4-7c1b-789a-bcde-123456789abc"]
    }
    ```
  - `HTTP 401 Unauthorized`: Invalid credentials or deactivated user.
  - `HTTP 403 Forbidden`: Account membership suspended or revoked for this tenant.
  - `HTTP 429 Too Many Requests`: Account locked due to repeated failures (5 attempts $\to$ 15-minute lockout).

#### Session Logout: `POST /api/v1/auth/logout`
Revokes an active JWT session token via Redis blacklist with TTL matching token expiration.
- **Headers:** `Authorization: Bearer <jwt_token>`
- **Response `HTTP 200 OK`:** `{"status": "logged_out", "message": "Session token revoked successfully"}`

#### Principal Profile: `GET /api/v1/auth/me`
Retrieves identity, tenant scopes, and effective permissions of the active principal. Performs real-time session revalidation against Redis and database.
- **Headers:** `Authorization: Bearer <jwt_or_api_key>` or `X-API-Key: <api_key>`
- **Response `HTTP 200 OK`:** Returns `PrincipalResponse` object with role, environment, and permissions.

---

### 3.2 Agent & Credential Management (`/api/v1/identity`)

#### Provision Agent Identity: `POST /api/v1/identity/agents`
Provisions an AI Agent under the authenticated tenant. Human admin restricted.
- **Request Body:**
  ```json
  {
    "name": "Refund Dispatcher Agent",
    "identity_urn": "urn:proofrail:agent:refund-dispatcher-v1",
    "framework": "langchain",
    "permissions": ["actions:propose", "actions:read"],
    "environment_id": "018f92a4-7c1b-789a-bcde-000000000001"
  }
  ```
- **Enforcement:** Disallows agents from acquiring human-only administrative permissions (`org_admin`, `admin`, `policies:write`, `memberships:write`).

#### List Agents: `GET /api/v1/identity/agents`
Lists all active agents in the authenticated tenant.

#### Create Agent API Key: `POST /api/v1/identity/agents/{agent_id}/api-keys`
Generates a cryptographically random API key (`pr_live_...` or `pr_test_...`).
- **Response `HTTP 201 Created`:**
  ```json
  {
    "id": "7b82c16a-39b4-4e78-9a2f-e8b4112e5a1b",
    "agent_id": "018f92a4-7c1b-789a-bcde-123456789abc",
    "tenant_id": "018f92a4-7c1b-789a-bcde-000000000001",
    "environment_id": "018f92a4-7c1b-789a-bcde-000000000001",
    "key_prefix": "a1b2c3d4",
    "raw_key": "pr_live_a1b2c3d4_8f9a2b3c4d5e6f7a8b9c0d1e2f3a4b5c",
    "name": "Payment Worker Production Key",
    "scopes": ["actions:propose", "actions:read"],
    "is_active": true,
    "expires_at": "2027-02-18T00:00:00Z",
    "created_at": "2026-11-20T00:00:00Z"
  }
  ```
  *Note:* `raw_key` is displayed exactly once upon creation. Plaintext is never stored in the database.

#### Rotate API Key: `POST /api/v1/identity/api-keys/{key_id}/rotate`
Issues a new API key and marks the old key superseded and revoked.

#### Revoke API Key: `DELETE /api/v1/identity/api-keys/{key_id}`
Immediately invalidates an API key.

#### Inspect Permissions: `GET /api/v1/identity/permissions`
Inspects effective permissions, environment constraints, and tenant memberships of the caller for the active tenant.
- **Request Headers:** `Authorization: Bearer <jwt_or_api_key>`, optional `X-Tenant-ID: <target_tenant_id>`
- **Response `HTTP 200 OK`:** Returns effective permissions and role resolved specifically for the active tenant.

---

### 3.3 Invitations & Membership Management (`/api/v1/identity`)

#### Create User Invitation: `POST /api/v1/identity/invitations`
Generates a cryptographically secure, single-use invitation for onboarding a new user into a tenant. Restricted to tenant administrators (`admin`) in their active tenant, or organization administrators (`org_admin`) across tenants within their organization boundary.
- **Request Headers:** `Authorization: Bearer <jwt_or_api_key>`
- **Request Body:**
  ```json
  {
    "email": "analyst@acme.com",
    "role": "operator",
    "tenant_id": "018f92a4-7c1b-789a-bcde-000000000001",
    "expires_in_hours": 72
  }
  ```
  *Note:* `tenant_id` is optional and defaults to caller's active tenant. Tenant admins can only specify their authorized active tenant. Specifying a different tenant is permitted only for `org_admin` within their verified organization boundary.
- **Response `HTTP 201 Created`:**
  ```json
  {
    "id": "8a71b2c3-4d5e-6f7a-8b9c-0d1e2f3a4b5c",
    "tenant_id": "018f92a4-7c1b-789a-bcde-000000000001",
    "email": "analyst@acme.com",
    "role": "operator",
    "invitation_token": "inv_x8K9m2P..._secure_entropy_32_bytes",
    "expires_at": "2026-11-23T01:30:00Z",
    "created_at": "2026-11-20T01:30:00Z"
  }
  ```
  *Note:* `invitation_token` is returned exactly once. Only the SHA-256 hash is retained.

#### Revoke User Invitation: `POST /api/v1/identity/invitations/{invitation_id}/revoke`
Revokes an unclaimed invitation. Restricted to tenant `admin` in the invitation's tenant or `org_admin` within the same organization.
- **Request Headers:** `Authorization: Bearer <jwt_or_api_key>`
- **Response `HTTP 200 OK`:** `{"status": "revoked", "invitation_id": "8a71b2c3-4d5e-6f7a-8b9c-0d1e2f3a4b5c"}`

#### List Tenant Memberships: `GET /api/v1/identity/memberships`
Lists all active, suspended, or revoked user memberships in the current tenant.
- **Request Headers:** `Authorization: Bearer <jwt_or_api_key>`
- **Response `HTTP 200 OK`:** Array of `MembershipResponse` objects.

#### Assign Tenant Membership: `POST /api/v1/identity/memberships`
Assigns an existing user to the tenant with a specific role. Restricted to tenant `admin` in their active tenant, or `org_admin` within the same organization.
- **Request Body:**
  ```json
  {
    "user_id": "018f92a4-7c1b-789a-bcde-123456789abc",
    "tenant_id": "018f92a4-7c1b-789a-bcde-000000000001",
    "role": "operator"
  }
  ```
- **Response `HTTP 201 Created`:** Returns `MembershipResponse`.

#### Update Membership Status / Role: `PATCH /api/v1/identity/memberships/{user_id}/{target_tenant_id}`
Modifies a user's role or status (`active`, `suspended`, `revoked`) within the target tenant. Restricted to `admin` in `target_tenant_id` or `org_admin` within the same organization.
- **Request Body:**
  ```json
  {
    "role": "auditor",
    "status": "active"
  }
  ```
- **Response `HTTP 200 OK`:** Returns updated `MembershipResponse`. Evicts cached sessions in Redis with zero delay.

#### Deactivate User Account: `POST /api/v1/identity/users/{user_id}/deactivate`
Deactivates a user.
- **Tenant Admin Caller:** Revokes the user's membership in the caller's tenant only (`status = 'revoked'`). The user's account remains active for their other authorized tenants.
  - **Response `HTTP 200 OK`:** `{"status": "membership_revoked", "user_id": "018f92a4-7c1b-789a-bcde-123456789abc", "tenant_id": "..."}`
- **Org Admin Caller:** Globally deactivates the user across the organization (`users.is_active = false`), terminating sessions across all member tenants.
  - **Response `HTTP 200 OK`:** `{"status": "deactivated_globally", "user_id": "018f92a4-7c1b-789a-bcde-123456789abc"}`

#### Globally Deactivate User Account: `POST /api/v1/identity/users/{user_id}/deactivate-global`
Dedicated endpoint restricted to organization administrators (`org_admin`) to deactivate a user account globally across all tenants. All active JWT sessions are immediately rejected on subsequent requests (`401 Unauthorized`).
- **Response `HTTP 200 OK`:** `{"status": "deactivated_globally", "user_id": "018f92a4-7c1b-789a-bcde-123456789abc"}`
